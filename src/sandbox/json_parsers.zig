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

fn optionalBool(obj: ObjectMap, key: []const u8) ParseError!?bool {
    const value = obj.get(key) orelse return null;
    return switch (value) {
        .null => null,
        .bool => |flag| flag,
        else => error.InvalidFieldType,
    };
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

fn arrayItems(value: Value, null_is_empty: bool) ParseError![]const Value {
    return switch (value) {
        .array => |array| array.items,
        .null => if (null_is_empty) &.{} else error.InvalidFieldType,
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
            return arrayItems(value, true);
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

fn freeStringArray(allocator: Allocator, items: [][]u8) void {
    for (items) |item| allocator.free(item);
    if (items.len > 0) allocator.free(items);
}

fn dupeStringArrayFromValue(allocator: Allocator, value: Value) ParseError![][]u8 {
    switch (value) {
        .null => return &.{},
        .array => |array| {
            var list: std.ArrayList([]u8) = .empty;
            errdefer {
                for (list.items) |item| allocator.free(item);
                list.deinit(allocator);
            }
            for (array.items) |item| {
                const text = switch (item) {
                    .string => |value_text| value_text,
                    else => return error.InvalidFieldType,
                };
                const copy = try dupe(allocator, text);
                errdefer allocator.free(copy);
                try list.append(allocator, copy);
            }
            if (list.items.len == 0) {
                list.deinit(allocator);
                return &.{};
            }
            return list.toOwnedSlice(allocator) catch error.OutOfMemory;
        },
        else => return error.InvalidFieldType,
    }
}

fn optionalStringArray(allocator: Allocator, obj: ObjectMap, key: []const u8) ParseError![][]u8 {
    const value = obj.get(key) orelse return &.{};
    return dupeStringArrayFromValue(allocator, value);
}

fn requiredStringArray(allocator: Allocator, obj: ObjectMap, key: []const u8) ParseError![][]u8 {
    const value = obj.get(key) orelse return error.MissingField;
    return dupeStringArrayFromValue(allocator, value);
}

fn parsePublishedPort(allocator: Allocator, value: Value) ParseError!backend.PublishedPort {
    const obj = try asObject(value);
    const host_ip = try dupeOptional(allocator, try optionalString(obj, "host_ip"));
    errdefer if (host_ip) |text| allocator.free(text);
    const protocol = try dupeOptional(allocator, try optionalString(obj, "protocol"));
    errdefer if (protocol) |text| allocator.free(text);
    const url = try dupeOptional(allocator, try optionalString(obj, "url"));
    errdefer if (url) |text| allocator.free(text);
    const name = try dupeOptional(allocator, try optionalString(obj, "name"));
    errdefer if (name) |text| allocator.free(text);

    return .{
        .host_ip = host_ip,
        .host_port = try optionalPort(obj, "host_port"),
        .sandbox_port = try optionalPort(obj, "sandbox_port"),
        .protocol = protocol,
        .url = url,
        .name = name,
    };
}

/// @implements(SBX-BCK-001.I8#13fa1d7a)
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
        const id = try dupeOptional(allocator, try optionalString(obj, "id"));
        errdefer if (id) |value| allocator.free(value);
        const agent = try dupe(allocator, try requiredString(obj, "agent"));
        errdefer allocator.free(agent);
        const status = try dupe(allocator, try requiredString(obj, "status"));
        errdefer allocator.free(status);
        const workspaces = try optionalStringArray(allocator, obj, "workspaces");
        errdefer freeStringArray(allocator, workspaces);
        const workspace = if (try optionalString(obj, "workspace")) |legacy|
            try dupe(allocator, legacy)
        else if (workspaces.len > 0)
            try dupe(allocator, workspaces[0])
        else
            null;
        errdefer if (workspace) |value| allocator.free(value);

        var parsed_ports: std.ArrayList(backend.PublishedPort) = .empty;
        errdefer {
            for (parsed_ports.items) |*port| port.deinit(allocator);
            parsed_ports.deinit(allocator);
        }
        if (obj.get("ports")) |ports_value| {
            const port_entries = try arrayItems(ports_value, true);
            for (port_entries) |port_value| {
                var port = try parsePublishedPort(allocator, port_value);
                errdefer port.deinit(allocator);
                try parsed_ports.append(allocator, port);
            }
        }
        const owned_ports: []backend.PublishedPort = if (parsed_ports.items.len == 0) blk: {
            parsed_ports.deinit(allocator);
            parsed_ports = .empty;
            break :blk &.{};
        } else parsed_ports.toOwnedSlice(allocator) catch return error.OutOfMemory;
        errdefer {
            for (owned_ports) |*port| port.deinit(allocator);
            if (owned_ports.len > 0) allocator.free(owned_ports);
        }

        try result.append(allocator, .{
            .name = name,
            .id = id,
            .agent = agent,
            .status = status,
            .workspace = workspace,
            .workspaces = workspaces,
            .ports = owned_ports,
        });
    }

    if (result.items.len == 0) {
        result.deinit(allocator);
        return &.{};
    }
    return result.toOwnedSlice(allocator) catch error.OutOfMemory;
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
    const sandbox_id = try dupeOptional(allocator, try optionalString(obj, "sandbox_id"));
    errdefer if (sandbox_id) |value| allocator.free(value);
    const proxy_type = try dupeOptional(allocator, try optionalString(obj, "proxy_type"));
    errdefer if (proxy_type) |value| allocator.free(value);
    const rule = try dupeOptional(allocator, try optionalString(obj, "rule"));
    errdefer if (rule) |value| allocator.free(value);
    const reason = try dupeOptional(allocator, try optionalString(obj, "reason"));
    errdefer if (reason) |value| allocator.free(value);
    const first_seen = try dupeOptional(allocator, try optionalString(obj, "first_seen"));
    errdefer if (first_seen) |value| allocator.free(value);
    const last_seen = try dupeOptional(allocator, try optionalString(obj, "last_seen"));
    errdefer if (last_seen) |value| allocator.free(value);
    const count_value = (try optionalInteger(obj, "count")) orelse 0;
    if (count_value < 0) return error.InvalidFieldType;

    return .{
        .host = host,
        .decision = resolved_decision,
        .sandbox_id = sandbox_id,
        .proxy_type = proxy_type,
        .rule = rule,
        .reason = reason,
        .count = @intCast(count_value),
        .first_seen = first_seen,
        .last_seen = last_seen,
    };
}

fn appendPolicyLogEntries(
    allocator: Allocator,
    result: *std.ArrayList(backend.NetworkLogEntry),
    value: Value,
    decision: ?backend.Decision,
) ParseError!void {
    const entries = try arrayItems(value, true);
    for (entries) |entry| {
        var parsed_entry = try parseNetworkLogEntry(allocator, entry, decision);
        errdefer parsed_entry.deinit(allocator);
        try result.append(allocator, parsed_entry);
    }
}

/// @implements(SBX-BCK-001.I8#13fa1d7a)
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
                var parsed_entry = try parseNetworkLogEntry(allocator, entry, null);
                errdefer parsed_entry.deinit(allocator);
                try result.append(allocator, parsed_entry);
            }
        },
        .object => |obj| {
            const allowed_value = obj.get("allowed");
            const blocked_value = obj.get("blocked");
            if (allowed_value == null and blocked_value == null) return error.MissingField;
            if (allowed_value) |value| try appendPolicyLogEntries(allocator, &result, value, .allow);
            if (blocked_value) |value| try appendPolicyLogEntries(allocator, &result, value, .deny);
        },
        else => return error.InvalidFieldType,
    }

    if (result.items.len == 0) {
        result.deinit(allocator);
        return &.{};
    }
    return result.toOwnedSlice(allocator) catch error.OutOfMemory;
}

fn validateDecision(text: []const u8) ParseError!void {
    if (std.mem.eql(u8, text, "allow") or std.mem.eql(u8, text, "deny")) return;
    return error.InvalidFieldType;
}

fn parsePolicyProvenance(allocator: Allocator, obj: ObjectMap) ParseError!?backend.PolicyProvenance {
    const value = obj.get("provenance") orelse return null;
    return switch (value) {
        .null => null,
        .object => |prov_obj| blk: {
            var prov = backend.PolicyProvenance{};
            errdefer prov.deinit(allocator);
            prov.created_via = try dupeOptional(allocator, try optionalString(prov_obj, "created_via"));
            prov.source = try dupeOptional(allocator, try optionalString(prov_obj, "source"));
            break :blk prov;
        },
        else => error.InvalidFieldType,
    };
}

/// @implements(SBX-BCK-001.I8#13fa1d7a)
pub fn parsePolicyLs(allocator: Allocator, input: []const u8) ParseError![]backend.PolicyRule {
    var parsed = try parseJson(allocator, input);
    defer parsed.deinit();

    const entries = try rootArray(parsed.value, "rules", "policies");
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
        const resource_type = try dupe(allocator, try requiredString(obj, "resource_type"));
        errdefer allocator.free(resource_type);
        const resources = try requiredStringArray(allocator, obj, "resources");
        errdefer freeStringArray(allocator, resources);
        const id = try dupeOptional(allocator, try optionalString(obj, "id"));
        errdefer if (id) |value| allocator.free(value);
        const policy_id = try dupeOptional(allocator, try optionalString(obj, "policy_id"));
        errdefer if (policy_id) |value| allocator.free(value);
        const policy_name = try dupeOptional(allocator, try optionalString(obj, "policy_name"));
        errdefer if (policy_name) |value| allocator.free(value);
        const scope = try dupeOptional(allocator, try optionalString(obj, "scope"));
        errdefer if (scope) |value| allocator.free(value);
        const applies_to = try dupeOptional(allocator, try optionalString(obj, "applies_to"));
        errdefer if (applies_to) |value| allocator.free(value);
        const origin = try dupeOptional(allocator, try optionalString(obj, "origin"));
        errdefer if (origin) |value| allocator.free(value);
        const layer = try dupeOptional(allocator, try optionalString(obj, "layer"));
        errdefer if (layer) |value| allocator.free(value);
        const status = try dupeOptional(allocator, try optionalString(obj, "status"));
        errdefer if (status) |value| allocator.free(value);
        const sandbox_id = try dupeOptional(allocator, try optionalString(obj, "sandbox_id"));
        errdefer if (sandbox_id) |value| allocator.free(value);
        var provenance = try parsePolicyProvenance(allocator, obj);
        errdefer if (provenance) |*value| value.deinit(allocator);
        const editable = (try optionalBool(obj, "editable")) orelse false;

        try result.append(allocator, .{
            .id = id,
            .policy_id = policy_id,
            .policy_name = policy_name,
            .scope = scope,
            .applies_to = applies_to,
            .resource_type = resource_type,
            .decision = decision,
            .resources = resources,
            .origin = origin,
            .layer = layer,
            .status = status,
            .editable = editable,
            .sandbox_id = sandbox_id,
            .provenance = provenance,
        });
    }

    if (result.items.len == 0) {
        result.deinit(allocator);
        return &.{};
    }
    return result.toOwnedSlice(allocator) catch error.OutOfMemory;
}

/// @implements(SBX-BCK-001.I8#13fa1d7a)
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
        const title = try dupe(allocator, try requiredString(obj, "title"));
        errdefer allocator.free(title);
        const detail = try dupeOptional(allocator, try optionalString(obj, "detail"));
        errdefer if (detail) |value| allocator.free(value);
        const sandbox_name = try dupeOptional(allocator, try optionalString(obj, "sandbox_name"));
        errdefer if (sandbox_name) |value| allocator.free(value);
        const created_at = try dupeOptional(allocator, try optionalString(obj, "created_at"));
        errdefer if (created_at) |value| allocator.free(value);

        const options_value = obj.get("options") orelse return error.MissingField;
        const option_entries = try arrayItems(options_value, true);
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
            try options.append(allocator, .{ .id = option_id, .label = label });
        }
        const owned_options: []backend.ApprovalOption = if (options.items.len == 0) blk: {
            options.deinit(allocator);
            options = .empty;
            break :blk &.{};
        } else options.toOwnedSlice(allocator) catch return error.OutOfMemory;
        errdefer {
            for (owned_options) |*option| option.deinit(allocator);
            if (owned_options.len > 0) allocator.free(owned_options);
        }

        try result.append(allocator, .{
            .id = id,
            .title = title,
            .detail = detail,
            .sandbox_name = sandbox_name,
            .created_at = created_at,
            .options = owned_options,
        });
    }

    if (result.items.len == 0) {
        result.deinit(allocator);
        return &.{};
    }
    return result.toOwnedSlice(allocator) catch error.OutOfMemory;
}

fn parseSecretEntry(allocator: Allocator, value: Value) ParseError!backend.SecretEntry {
    const obj = try asObject(value);
    const name = try dupe(allocator, try requiredString(obj, "name"));
    errdefer allocator.free(name);
    const kind = try dupeOptional(allocator, try optionalString(obj, "kind")) orelse
        try dupe(allocator, "static");
    errdefer allocator.free(kind);
    const scope = try dupeOptional(allocator, try optionalString(obj, "scope"));
    errdefer if (scope) |text| allocator.free(text);
    const type_name = try dupeOptional(allocator, try optionalString(obj, "type"));
    errdefer if (type_name) |text| allocator.free(text);
    const source = try dupeOptional(allocator, try optionalString(obj, "source"));
    errdefer if (source) |text| allocator.free(text);
    const refresh = try dupeOptional(allocator, try optionalString(obj, "refresh"));
    errdefer if (refresh) |text| allocator.free(text);
    const secret_type = try dupeOptional(allocator, try optionalString(obj, "secret_type"));
    errdefer if (secret_type) |text| allocator.free(text);
    const created_at = try dupeOptional(allocator, try optionalString(obj, "created_at"));
    errdefer if (created_at) |text| allocator.free(text);
    const username = try dupeOptional(allocator, try optionalString(obj, "username"));
    errdefer if (username) |text| allocator.free(text);
    const hosts = try optionalStringArray(allocator, obj, "hosts");
    errdefer freeStringArray(allocator, hosts);
    const env = try dupeOptional(allocator, try optionalString(obj, "env"));
    errdefer if (env) |text| allocator.free(text);
    const placeholder = try dupeOptional(allocator, try optionalString(obj, "placeholder"));
    errdefer if (placeholder) |text| allocator.free(text);

    return .{
        .name = name,
        .kind = kind,
        .scope = scope,
        .type_name = type_name,
        .source = source,
        .refresh = refresh,
        .secret_type = secret_type,
        .created_at = created_at,
        .username = username,
        .hosts = hosts,
        .env = env,
        .placeholder = placeholder,
        .targets = &.{},
        .custom = false,
    };
}

fn duplicateString(source: ?[]const u8, allocator: Allocator) ParseError!?[]u8 {
    if (source) |text| {
        if (text.len == 0) return null;
        return try dupe(allocator, text);
    }
    return null;
}

fn parseCustomSecretName(allocator: Allocator, obj: ObjectMap) ParseError![]u8 {
    if (try duplicateString(try optionalString(obj, "name"), allocator)) |name| return name;
    if (try duplicateString(try optionalString(obj, "placeholder"), allocator)) |name| return name;
    if (try duplicateString(try optionalString(obj, "env"), allocator)) |name| return name;
    if (obj.get("targets")) |targets_value| {
        const targets = try arrayItems(targets_value, true);
        if (targets.len > 0) {
            const first = switch (targets[0]) {
                .string => |text| text,
                else => return error.InvalidFieldType,
            };
            if (first.len > 0) return try dupe(allocator, first);
        }
    }
    return try dupe(allocator, "custom-secret");
}

fn parseCustomSecretEntry(allocator: Allocator, value: Value) ParseError!backend.SecretEntry {
    const obj = try asObject(value);
    const name = try parseCustomSecretName(allocator, obj);
    errdefer allocator.free(name);
    const kind = try dupeOptional(allocator, try optionalString(obj, "kind")) orelse
        try dupe(allocator, "static");
    errdefer allocator.free(kind);
    const scope = try dupeOptional(allocator, try optionalString(obj, "scope"));
    errdefer if (scope) |text| allocator.free(text);
    const source = try dupeOptional(allocator, try optionalString(obj, "source"));
    errdefer if (source) |text| allocator.free(text);
    const refresh = try dupeOptional(allocator, try optionalString(obj, "refresh"));
    errdefer if (refresh) |text| allocator.free(text);
    const env = try dupeOptional(allocator, try optionalString(obj, "env"));
    errdefer if (env) |text| allocator.free(text);
    const placeholder = try dupeOptional(allocator, try optionalString(obj, "placeholder"));
    errdefer if (placeholder) |text| allocator.free(text);
    const targets = try optionalStringArray(allocator, obj, "targets");
    errdefer freeStringArray(allocator, targets);

    return .{
        .name = name,
        .kind = kind,
        .scope = scope,
        .type_name = null,
        .source = source,
        .refresh = refresh,
        .secret_type = null,
        .created_at = null,
        .username = null,
        .hosts = &.{},
        .env = env,
        .placeholder = placeholder,
        .targets = targets,
        .custom = true,
    };
}

/// @implements(SBX-BCK-001.I8#13fa1d7a)
pub fn parseSecretLs(allocator: Allocator, input: []const u8) ParseError![]backend.SecretEntry {
    var parsed = try parseJson(allocator, input);
    defer parsed.deinit();

    var result: std.ArrayList(backend.SecretEntry) = .empty;
    errdefer {
        for (result.items) |*item| item.deinit(allocator);
        result.deinit(allocator);
    }

    var secret_entries: []const Value = &.{};
    var custom_entries: []const Value = &.{};
    switch (parsed.value) {
        .array => |array| {
            secret_entries = array.items;
        },
        .object => |obj| {
            const secrets_value = obj.get("secrets") orelse return error.MissingField;
            secret_entries = try arrayItems(secrets_value, true);
            if (obj.get("custom_secrets")) |custom_value| {
                custom_entries = try arrayItems(custom_value, true);
            }
            if (obj.get("shadowed_services")) |shadowed_value| {
                _ = try arrayItems(shadowed_value, true);
            }
            if (try optionalInteger(obj, "env_only_count")) |count| {
                if (count < 0) return error.InvalidFieldType;
            }
        },
        else => return error.InvalidFieldType,
    }

    for (secret_entries) |entry| {
        var secret_entry = try parseSecretEntry(allocator, entry);
        errdefer secret_entry.deinit(allocator);
        try result.append(allocator, secret_entry);
    }
    for (custom_entries) |entry| {
        var custom_entry = try parseCustomSecretEntry(allocator, entry);
        errdefer custom_entry.deinit(allocator);
        try result.append(allocator, custom_entry);
    }

    if (result.items.len == 0) {
        result.deinit(allocator);
        return &.{};
    }
    return result.toOwnedSlice(allocator) catch error.OutOfMemory;
}

/// Parse `sbx skills ls --no-input --json` output, treating Go `null` skills as empty.
/// @implements(SBX-BCK-001.I8#13fa1d7a)
/// @implements(SBX-BCK-001.I9#21cbe7de)
/// @implements(SKL-MGT-001.I1#6e61a526)
pub fn parseSkillsLs(allocator: Allocator, input: []const u8) ParseError!backend.SkillsList {
    var parsed = try parseJson(allocator, input);
    defer parsed.deinit();

    const obj = try asObject(parsed.value);
    const store_text = try requiredString(obj, "store");
    const store = try dupe(allocator, store_text);
    errdefer allocator.free(store);
    const skills_value = obj.get("skills") orelse return error.MissingField;
    const skills = try dupeStringArrayFromValue(allocator, skills_value);
    return .{ .store = store, .skills = skills };
}

/// Parse `sbx policy profile ls --json` output into profile names. Accepts
/// either a root array or an object with a `profiles` array of strings/objects.
/// @implements(SBX-BCK-001.I6#54ebad31)
pub fn parsePolicyProfiles(allocator: Allocator, input: []const u8) ParseError![]backend.PolicyProfile {
    var parsed = try parseJson(allocator, input);
    defer parsed.deinit();

    const items = try rootArray(parsed.value, "profiles", null);
    var result: std.ArrayList(backend.PolicyProfile) = .empty;
    errdefer {
        for (result.items) |*item| item.deinit(allocator);
        result.deinit(allocator);
    }
    for (items) |item| {
        const name_text = switch (item) {
            .string => |text| text,
            .object => |obj| try requiredString(obj, "name"),
            else => return error.InvalidFieldType,
        };
        const name = try dupe(allocator, name_text);
        errdefer allocator.free(name);
        try result.append(allocator, .{ .name = name });
    }
    if (result.items.len == 0) {
        result.deinit(allocator);
        return &.{};
    }
    return result.toOwnedSlice(allocator) catch error.OutOfMemory;
}

/// Errors returned when parsing `/proc/stat` + `/proc/meminfo` output.
pub const ProcStatsError = error{MalformedProcStats};

fn parseProcNumber(token: []const u8) ProcStatsError!u64 {
    if (token.len == 0) return error.MalformedProcStats;
    for (token) |ch| {
        if (!std.ascii.isDigit(ch)) return error.MalformedProcStats;
    }
    return std.fmt.parseInt(u64, token, 10) catch error.MalformedProcStats;
}

/// Parse the combined `/proc/stat` + `/proc/meminfo` fixture captured from
/// `sbx exec --no-input <sandbox> head -n 3 /proc/stat /proc/meminfo`.
/// @implements(SBX-BCK-001.I8#13fa1d7a)
/// @implements(SBX-BCK-001.I4#87cdf54f)
pub fn parseProcStats(input: []const u8) ProcStatsError!backend.VmProcSample {
    var cpu_total: u64 = 0;
    var cpu_idle: u64 = 0;
    var mem_total_kb: u64 = 0;
    var mem_available_kb: u64 = 0;
    var mem_free_kb: u64 = 0;
    var have_cpu = false;
    var have_mem_total = false;
    var have_mem_available = false;
    var have_mem_free = false;

    var lines = std.mem.splitScalar(u8, input, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0) continue;
        if (std.mem.startsWith(u8, line, "cpu ") or std.mem.startsWith(u8, line, "cpu\t")) {
            if (have_cpu) continue;
            var tokens = std.mem.tokenizeAny(u8, line, " \t");
            const label = tokens.next() orelse return error.MalformedProcStats;
            if (!std.mem.eql(u8, label, "cpu")) continue;
            var index: usize = 0;
            var seen: usize = 0;
            while (tokens.next()) |tok| : (index += 1) {
                const value = try parseProcNumber(tok);
                if (index < 8) {
                    seen += 1;
                    cpu_total +|= value;
                    if (index == 3 or index == 4) cpu_idle +|= value;
                }
            }
            if (seen < 4) return error.MalformedProcStats;
            have_cpu = true;
            continue;
        }
        if (std.mem.startsWith(u8, line, "MemTotal:")) {
            var tokens = std.mem.tokenizeAny(u8, line, " \t");
            const label = tokens.next() orelse return error.MalformedProcStats;
            if (!std.mem.eql(u8, label, "MemTotal:")) return error.MalformedProcStats;
            const value_text = tokens.next() orelse return error.MalformedProcStats;
            const unit = tokens.next() orelse return error.MalformedProcStats;
            if (!std.mem.eql(u8, unit, "kB")) return error.MalformedProcStats;
            if (tokens.next() != null) return error.MalformedProcStats;
            mem_total_kb = try parseProcNumber(value_text);
            have_mem_total = true;
            continue;
        }
        if (std.mem.startsWith(u8, line, "MemAvailable:") or std.mem.startsWith(u8, line, "MemFree:")) {
            var tokens = std.mem.tokenizeAny(u8, line, " \t");
            const label = tokens.next() orelse return error.MalformedProcStats;
            const is_available = std.mem.eql(u8, label, "MemAvailable:");
            const is_free = std.mem.eql(u8, label, "MemFree:");
            if (!is_available and !is_free) return error.MalformedProcStats;
            const value_text = tokens.next() orelse return error.MalformedProcStats;
            const unit = tokens.next() orelse return error.MalformedProcStats;
            if (!std.mem.eql(u8, unit, "kB")) return error.MalformedProcStats;
            if (tokens.next() != null) return error.MalformedProcStats;
            const parsed_value = try parseProcNumber(value_text);
            if (is_available) {
                mem_available_kb = parsed_value;
                have_mem_available = true;
            } else {
                mem_free_kb = parsed_value;
                have_mem_free = true;
            }
            continue;
        }
    }
    if (!have_cpu or !have_mem_total or !(have_mem_available or have_mem_free)) return error.MalformedProcStats;
    return .{
        .cpu_total = cpu_total,
        .cpu_idle = cpu_idle,
        .mem_total_kb = mem_total_kb,
        .mem_available_kb = if (have_mem_available) mem_available_kb else mem_free_kb,
    };
}

/// @implements(SBX-BCK-001.I8#13fa1d7a)
pub fn parseEventLine(allocator: Allocator, line: []const u8) ParseError!backend.Event {
    const trimmed = std.mem.trim(u8, line, " \t\r");
    if (trimmed.len == 0) return error.MalformedJson;

    var parsed = try parseJson(allocator, trimmed);
    defer parsed.deinit();

    const obj = try asObject(parsed.value);
    const event_type = try dupe(allocator, try requiredString(obj, "type"));
    errdefer allocator.free(event_type);
    const sandbox_name = try dupeOptional(allocator, try optionalString(obj, "sandbox_name"));
    errdefer if (sandbox_name) |value| allocator.free(value);
    const sandbox_id = try dupeOptional(allocator, try optionalString(obj, "sandbox_id"));
    errdefer if (sandbox_id) |value| allocator.free(value);
    const id = try dupeOptional(allocator, try optionalString(obj, "id"));
    errdefer if (id) |value| allocator.free(value);
    const action = try dupeOptional(allocator, try optionalString(obj, "action"));
    errdefer if (action) |value| allocator.free(value);
    const timestamp = try dupeOptional(allocator, try optionalString(obj, "timestamp"));
    errdefer if (timestamp) |value| allocator.free(value);
    const created_at = try dupeOptional(allocator, try optionalString(obj, "created_at"));
    errdefer if (created_at) |value| allocator.free(value);

    const seq_value = try optionalInteger(obj, "seq");
    if (seq_value) |value| {
        if (value < 0) return error.InvalidFieldType;
    }
    const seq: ?u64 = if (seq_value) |value| @intCast(value) else null;

    var host: ?[]u8 = null;
    errdefer if (host) |value| allocator.free(value);
    var message: ?[]u8 = null;
    errdefer if (message) |value| allocator.free(value);
    var protocol: ?[]u8 = null;
    errdefer if (protocol) |value| allocator.free(value);
    var port: ?u16 = null;
    var count: ?u64 = null;

    if (obj.get("data")) |data_value| {
        switch (data_value) {
            .null => {},
            .object => |data| {
                host = try dupeOptional(allocator, try optionalString(data, "host"));
                const raw_message = (try optionalString(data, "message")) orelse (try optionalString(data, "reason"));
                message = try dupeOptional(allocator, raw_message);
                protocol = try dupeOptional(allocator, try optionalString(data, "protocol"));
                port = try optionalPort(data, "port");
                if (try optionalInteger(data, "count")) |raw_count| {
                    if (raw_count < 0) return error.InvalidFieldType;
                    count = @intCast(raw_count);
                }
            },
            else => return error.InvalidFieldType,
        }
    }

    return .{
        .event_type = event_type,
        .sandbox_name = sandbox_name,
        .sandbox_id = sandbox_id,
        .id = id,
        .action = action,
        .host = host,
        .message = message,
        .timestamp = timestamp,
        .created_at = created_at,
        .seq = seq,
        .count = count,
        .port = port,
        .protocol = protocol,
    };
}

/// Parses newline-delimited JSON events from a recorded `sbx events --json`
/// fixture.
/// @implements(SBX-BCK-001.I8#13fa1d7a)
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
        var event = try parseEventLine(allocator, trimmed);
        errdefer event.deinit(allocator);
        try result.append(allocator, event);
    }

    if (result.items.len == 0) {
        result.deinit(allocator);
        return &.{};
    }
    return result.toOwnedSlice(allocator) catch error.OutOfMemory;
}

fn readFixture(allocator: Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
}

test "SBX-BCK-001.I8 parses sbx ls fixture" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const input = try readFixture(std.testing.allocator, "testdata/sbx/json/ls.json");
    defer std.testing.allocator.free(input);

    const items = try parseLs(std.testing.allocator, input);
    defer backend.freeItems(backend.SandboxInfo, std.testing.allocator, items);

    try std.testing.expectEqual(@as(usize, 2), items.len);
    try std.testing.expectEqualStrings("claude-demo", items[0].name);
    try std.testing.expectEqualStrings("sbx-123", items[0].id.?);
    try std.testing.expectEqualStrings("claude", items[0].agent);
    try std.testing.expectEqualStrings("running", items[0].status);
    try std.testing.expectEqualStrings("/work/demo", items[0].workspace.?);
    try std.testing.expectEqual(@as(usize, 2), items[0].workspaces.len);
    try std.testing.expectEqualStrings("/work/shared", items[0].workspaces[1]);
    try std.testing.expectEqual(@as(usize, 1), items[0].ports.len);
    try std.testing.expectEqualStrings("127.0.0.1", items[0].ports[0].host_ip.?);
    try std.testing.expectEqual(@as(?u16, 8080), items[0].ports[0].host_port);
    try std.testing.expectEqual(@as(?u16, 80), items[0].ports[0].sandbox_port);
    try std.testing.expectEqualStrings("tcp", items[0].ports[0].protocol.?);
    try std.testing.expectEqualStrings("http://localhost:8080", items[0].ports[0].url.?);
    try std.testing.expectEqualStrings("web", items[0].ports[0].name.?);
    try std.testing.expectEqualStrings("opencode-api-dev", items[1].name);
    try std.testing.expectEqualStrings("stopped", items[1].status);
    try std.testing.expect(items[1].workspace == null);
    try std.testing.expectEqual(@as(usize, 0), items[1].workspaces.len);
    try std.testing.expectEqual(@as(usize, 0), items[1].ports.len);
}

test "SBX-BCK-001.I8 parses sbx policy log fixture" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const input = try readFixture(std.testing.allocator, "testdata/sbx/json/policy_log.json");
    defer std.testing.allocator.free(input);

    const items = try parsePolicyLog(std.testing.allocator, input);
    defer backend.freeItems(backend.NetworkLogEntry, std.testing.allocator, items);

    try std.testing.expectEqual(@as(usize, 3), items.len);
    try std.testing.expectEqualStrings("api.example.com", items[0].host);
    try std.testing.expectEqual(backend.Decision.allow, items[0].decision);
    try std.testing.expectEqualStrings("sbx-123", items[0].sandbox_id.?);
    try std.testing.expectEqualStrings("mitm", items[0].proxy_type.?);
    try std.testing.expectEqualStrings("allow api.example.com", items[0].rule.?);
    try std.testing.expectEqualStrings("matched allow rule", items[0].reason.?);
    try std.testing.expectEqual(@as(u64, 12), items[0].count);
    try std.testing.expectEqualStrings("2026-12-29T09:55:00Z", items[0].first_seen.?);
    try std.testing.expectEqualStrings("2026-12-29T10:00:00Z", items[0].last_seen.?);
    try std.testing.expectEqualStrings("registry.npmjs.org", items[1].host);
    try std.testing.expectEqual(backend.Decision.deny, items[1].decision);
    try std.testing.expectEqual(@as(u64, 3), items[1].count);
    try std.testing.expectEqualStrings("ads.example.com", items[2].host);
    try std.testing.expectEqual(backend.Decision.deny, items[2].decision);
}

test "SBX-BCK-001.I8 parses sbx policy ls fixture" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const input = try readFixture(std.testing.allocator, "testdata/sbx/json/policy_ls.json");
    defer std.testing.allocator.free(input);

    const items = try parsePolicyLs(std.testing.allocator, input);
    defer backend.freeItems(backend.PolicyRule, std.testing.allocator, items);

    try std.testing.expectEqual(@as(usize, 2), items.len);
    try std.testing.expectEqualStrings("rule-42", items[0].id.?);
    try std.testing.expectEqualStrings("local", items[0].policy_id.?);
    try std.testing.expectEqualStrings("local", items[0].policy_name.?);
    try std.testing.expectEqualStrings("sandbox", items[0].scope.?);
    try std.testing.expectEqualStrings("claude-demo", items[0].applies_to.?);
    try std.testing.expectEqualStrings("network", items[0].resource_type);
    try std.testing.expectEqualStrings("deny", items[0].decision);
    try std.testing.expectEqual(@as(usize, 2), items[0].resources.len);
    try std.testing.expectEqualStrings("api.example.com", items[0].resources[0]);
    try std.testing.expectEqualStrings("cdn.example.com", items[0].resources[1]);
    try std.testing.expectEqualStrings("added", items[0].provenance.?.created_via.?);
    try std.testing.expectEqualStrings("sbx policy deny network", items[0].provenance.?.source.?);
    try std.testing.expect(items[0].editable);
    try std.testing.expectEqualStrings("sbx-123", items[0].sandbox_id.?);
    try std.testing.expectEqualStrings("allow", items[1].decision);
    try std.testing.expectEqualStrings("**.example.com", items[1].resources[0]);
    try std.testing.expectEqualStrings("global", items[1].scope.?);
    try std.testing.expect(!items[1].editable);
    try std.testing.expect(items[1].provenance == null);
}

test "SBX-BCK-001.I8 parses sbx policy approval ls fixture" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const input = try readFixture(std.testing.allocator, "testdata/sbx/json/approval_ls.json");
    defer std.testing.allocator.free(input);

    const items = try parseApprovalLs(std.testing.allocator, input);
    defer backend.freeItems(backend.ApprovalRequest, std.testing.allocator, items);

    try std.testing.expectEqual(@as(usize, 2), items.len);
    try std.testing.expectEqualStrings("apr-123", items[0].id);
    try std.testing.expectEqualStrings("Allow network access to api.example.com", items[0].title);
    try std.testing.expectEqualStrings("claude-demo", items[0].sandbox_name.?);
    try std.testing.expect(std.mem.indexOf(u8, items[0].detail.?, "api.example.com") != null);
    try std.testing.expectEqual(@as(usize, 3), items[0].options.len);
    try std.testing.expectEqualStrings("opt-allow-once", items[0].options[0].id);
    try std.testing.expectEqualStrings("Allow once", items[0].options[0].label);
    try std.testing.expectEqualStrings("opt-dismiss", items[0].options[2].id);
    try std.testing.expectEqualStrings("opencode-api-dev", items[1].sandbox_name.?);
    try std.testing.expect(items[1].detail == null);
}

test "SBX-BCK-001.I8 parses sbx secret ls fixture including custom secrets" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const input = try readFixture(std.testing.allocator, "testdata/sbx/json/secret_ls.json");
    defer std.testing.allocator.free(input);

    const items = try parseSecretLs(std.testing.allocator, input);
    defer backend.freeItems(backend.SecretEntry, std.testing.allocator, items);

    try std.testing.expectEqual(@as(usize, 4), items.len);
    try std.testing.expectEqualStrings("openrouter", items[0].name);
    try std.testing.expectEqualStrings("static", items[0].kind);
    try std.testing.expectEqualStrings("service", items[0].type_name.?);
    try std.testing.expectEqualStrings("global", items[0].scope.?);
    try std.testing.expect(!items[0].custom);
    try std.testing.expectEqualStrings("anthropic", items[1].name);
    try std.testing.expectEqualStrings("command", items[1].kind);
    try std.testing.expectEqualStrings("/usr/bin/op read op://Private/Anthropic/api-key", items[1].source.?);
    try std.testing.expectEqualStrings("30m", items[1].refresh.?);
    try std.testing.expectEqual(@as(usize, 2), items[1].hosts.len);
    try std.testing.expectEqualStrings("api.anthropic.com", items[1].hosts[0]);
    try std.testing.expectEqualStrings("openai", items[2].name);
    try std.testing.expectEqualStrings("oauth", items[2].type_name.?);
    try std.testing.expectEqualStrings("sbx_custom_placeholder", items[3].name);
    try std.testing.expect(items[3].custom);
    try std.testing.expectEqualStrings("command", items[3].kind);
    try std.testing.expectEqualStrings("/usr/bin/gh auth token", items[3].source.?);
    try std.testing.expectEqualStrings("1h", items[3].refresh.?);
    try std.testing.expectEqualStrings("API_TOKEN", items[3].env.?);
    try std.testing.expectEqualStrings("sbx_custom_placeholder", items[3].placeholder.?);
    try std.testing.expectEqual(@as(usize, 1), items[3].targets.len);
    try std.testing.expectEqualStrings("api.example.com", items[3].targets[0]);
}

test "SBX-BCK-001.I8 parses sbx events fixture line by line" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const input = try readFixture(std.testing.allocator, "testdata/sbx/json/events.json");
    defer std.testing.allocator.free(input);

    const items = try parseEvents(std.testing.allocator, input);
    defer backend.freeItems(backend.Event, std.testing.allocator, items);

    try std.testing.expectEqual(@as(usize, 12), items.len);

    try std.testing.expectEqualStrings("sandbox.lifecycle", items[0].event_type);
    try std.testing.expectEqualStrings("started", items[0].action.?);
    try std.testing.expectEqualStrings("claude-demo", items[0].sandbox_name.?);
    try std.testing.expect(items[0].seq == null);

    try std.testing.expectEqualStrings("evt-001", items[0].id.?);
    try std.testing.expectEqualStrings("2026-12-30T10:00:00Z", items[0].timestamp.?);

    try std.testing.expectEqualStrings("sandbox.ports", items[1].event_type);
    try std.testing.expectEqualStrings("published", items[1].action.?);
    try std.testing.expectEqualStrings("claude-demo", items[1].sandbox_name.?);
    try std.testing.expectEqualStrings("evt-002", items[1].id.?);
    try std.testing.expect(items[1].seq == null);
    try std.testing.expect(items[1].protocol == null);
    try std.testing.expect(items[1].port == null);

    try std.testing.expectEqualStrings("policy.network", items[2].event_type);
    try std.testing.expectEqualStrings("allowed", items[2].action.?);
    try std.testing.expectEqualStrings("deb.debian.org:443", items[2].host.?);
    try std.testing.expectEqual(@as(?u16, null), items[2].port);
    try std.testing.expect(items[2].protocol == null);
    try std.testing.expectEqual(@as(?u64, 7), items[2].count);
    try std.testing.expectEqualStrings("evt-003", items[2].id.?);
    try std.testing.expectEqualStrings("2026-12-30T10:00:02Z", items[2].timestamp.?);
    try std.testing.expectEqualStrings("matched allow rule", items[2].message.?);
    try std.testing.expect(items[2].seq == null);

    try std.testing.expectEqualStrings("policy.network", items[3].event_type);
    try std.testing.expectEqualStrings("blocked", items[3].action.?);
    try std.testing.expect(items[3].sandbox_id == null);
    try std.testing.expectEqualStrings("evt-004", items[3].id.?);
    try std.testing.expectEqualStrings("2026-12-30T10:00:03Z", items[3].timestamp.?);
    try std.testing.expectEqualStrings("registry.npmjs.org:443", items[3].host.?);
    try std.testing.expectEqual(@as(?u16, null), items[3].port);
    try std.testing.expect(items[3].protocol == null);
    try std.testing.expectEqual(@as(?u64, 3), items[3].count);
    try std.testing.expectEqualStrings("No matching allow rule (default deny)", items[3].message.?);
    try std.testing.expect(items[3].seq == null);

    try std.testing.expectEqualStrings("other-sandbox", items[4].sandbox_name.?);
    try std.testing.expectEqualStrings("ads.example.com:443", items[4].host.?);
    try std.testing.expectEqual(@as(?u64, 1), items[4].count);
    try std.testing.expectEqualStrings("sync", items[5].event_type);
    try std.testing.expectEqualStrings("complete", items[5].action.?);
    try std.testing.expectEqualStrings("evt-006", items[5].id.?);
    try std.testing.expectEqualStrings("2026-12-30T10:00:05Z", items[5].timestamp.?);
    try std.testing.expect(items[5].sandbox_name == null);

    try std.testing.expectEqualStrings("policy.network", items[6].event_type);
    try std.testing.expectEqualStrings("blocked", items[6].action.?);
    try std.testing.expectEqualStrings("blocked-live.example.com:443", items[6].host.?);
    try std.testing.expectEqual(@as(?u64, 1), items[6].seq);
    try std.testing.expectEqual(@as(?u64, 1), items[6].count);
    try std.testing.expectEqualStrings("evt-007", items[6].id.?);
    try std.testing.expectEqualStrings("No matching allow rule (default deny)", items[6].message.?);

    try std.testing.expectEqualStrings("policy.network", items[7].event_type);
    try std.testing.expectEqualStrings("allowed", items[7].action.?);
    try std.testing.expectEqualStrings("allowed-live.example.com:443", items[7].host.?);
    try std.testing.expectEqual(@as(?u64, 2), items[7].seq);
    try std.testing.expectEqual(@as(?u64, 1), items[7].count);
    try std.testing.expectEqualStrings("evt-008", items[7].id.?);

    try std.testing.expectEqualStrings("policy.approval", items[8].event_type);
    try std.testing.expectEqualStrings("opened", items[8].action.?);
    try std.testing.expectEqual(@as(?u64, 3), items[8].seq);

    try std.testing.expectEqualStrings("approval.opened", items[9].event_type);
    try std.testing.expectEqualStrings("opened", items[9].action.?);
    try std.testing.expectEqual(@as(?u64, 4), items[9].seq);

    try std.testing.expectEqualStrings("evt-legacy", items[10].id.?);
    try std.testing.expectEqualStrings("network.blocked", items[10].event_type);
    try std.testing.expectEqualStrings("legacy.example.com", items[10].host.?);
    try std.testing.expectEqualStrings("blocked by default deny", items[10].message.?);
    try std.testing.expectEqualStrings("2026-12-30T10:01:04Z", items[10].created_at.?);

    try std.testing.expectEqualStrings("daemon.started", items[11].event_type);
    try std.testing.expect(items[11].sandbox_name == null);
    try std.testing.expect(items[11].host == null);
}

test "SBX-BCK-001.I8 parseEventLine falls back to data.reason for sbx v0.54.1 policy events" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const allocator = std.testing.allocator;

    var blocked = try parseEventLine(allocator, "{\"type\":\"policy.network\",\"action\":\"blocked\",\"seq\":7,\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"foo:443\",\"count\":3,\"reason\":\"No matching allow rule (default deny)\"}}");
    defer blocked.deinit(allocator);
    try std.testing.expectEqualStrings("policy.network", blocked.event_type);
    try std.testing.expectEqualStrings("blocked", blocked.action.?);
    try std.testing.expectEqualStrings("foo:443", blocked.host.?);
    try std.testing.expectEqual(@as(?u64, 3), blocked.count);
    try std.testing.expectEqualStrings("No matching allow rule (default deny)", blocked.message.?);
    try std.testing.expectEqual(@as(?u64, 7), blocked.seq);

    var allowed = try parseEventLine(allocator, "{\"type\":\"policy.network\",\"action\":\"allowed\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"api.example.com\",\"reason\":\"matched allow rule\"}}");
    defer allowed.deinit(allocator);
    try std.testing.expectEqualStrings("allowed", allowed.action.?);
    try std.testing.expectEqualStrings("matched allow rule", allowed.message.?);
    try std.testing.expect(allowed.count == null);

    // Explicit data.message still wins over data.reason when both are present.
    var explicit = try parseEventLine(allocator, "{\"type\":\"policy.network\",\"action\":\"blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"h:443\",\"message\":\"explicit message\",\"reason\":\"fallback reason\"}}");
    defer explicit.deinit(allocator);
    try std.testing.expectEqualStrings("explicit message", explicit.message.?);

    var ports = try parseEventLine(allocator, "{\"type\":\"sandbox.ports\",\"action\":\"published\",\"sandbox_name\":\"claude-demo\",\"data\":{\"ports\":[{\"host_port\":8080,\"sandbox_port\":80}]}}");
    defer ports.deinit(allocator);
    try std.testing.expectEqualStrings("sandbox.ports", ports.event_type);
    try std.testing.expectEqualStrings("published", ports.action.?);
    try std.testing.expect(ports.sandbox_name != null);
    try std.testing.expect(ports.port == null);
    try std.testing.expect(ports.protocol == null);

    var sync = try parseEventLine(allocator, "{\"type\":\"sync\",\"action\":\"complete\",\"id\":\"evt-sync\",\"timestamp\":\"2026-12-30T10:00:05Z\"}");
    defer sync.deinit(allocator);
    try std.testing.expectEqualStrings("sync", sync.event_type);
    try std.testing.expectEqualStrings("complete", sync.action.?);
    try std.testing.expectEqualStrings("evt-sync", sync.id.?);
    try std.testing.expectEqualStrings("2026-12-30T10:00:05Z", sync.timestamp.?);
    try std.testing.expect(sync.sandbox_name == null);
}

test "SBX-BCK-001.I8 parseEventLine parses real sbx v0.54.1 sandbox.ports data.ports arrays" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const allocator = std.testing.allocator;

    var empty = try parseEventLine(allocator, "{\"type\":\"sandbox.ports\",\"action\":\"published\",\"data\":{\"ports\":[]},\"id\":\"evt-ports-empty\",\"sandbox_name\":\"claude-demo\",\"timestamp\":\"2026-12-30T10:00:01Z\"}");
    defer empty.deinit(allocator);
    try std.testing.expectEqualStrings("sandbox.ports", empty.event_type);
    try std.testing.expectEqualStrings("published", empty.action.?);
    try std.testing.expectEqualStrings("evt-ports-empty", empty.id.?);
    try std.testing.expectEqualStrings("claude-demo", empty.sandbox_name.?);
    try std.testing.expectEqualStrings("2026-12-30T10:00:01Z", empty.timestamp.?);
    try std.testing.expect(empty.host == null);
    try std.testing.expect(empty.port == null);
    try std.testing.expect(empty.protocol == null);
    try std.testing.expect(empty.count == null);

    var populated = try parseEventLine(allocator, "{\"type\":\"sandbox.ports\",\"action\":\"published\",\"data\":{\"ports\":[{\"host_port\":8080,\"sandbox_port\":80}]},\"id\":\"evt-ports-populated\",\"sandbox_name\":\"claude-demo\",\"timestamp\":\"2026-12-30T10:00:02Z\"}");
    defer populated.deinit(allocator);
    try std.testing.expectEqualStrings("sandbox.ports", populated.event_type);
    try std.testing.expectEqualStrings("published", populated.action.?);
    try std.testing.expectEqualStrings("evt-ports-populated", populated.id.?);
    try std.testing.expect(populated.port == null);
    try std.testing.expect(populated.protocol == null);
}

test "SBX-BCK-001.I8 parseEventLine parses real sbx v0.54.1 policy.network fields and validates data.count" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const allocator = std.testing.allocator;

    const real_blocked =
        "{\"type\":\"policy.network\",\"action\":\"blocked\",\"seq\":9,\"id\":\"evt-net-1\",\"sandbox_name\":\"claude-demo\",\"timestamp\":\"2026-12-30T10:01:00Z\",\"data\":{\"count\":3,\"host\":\"deb.debian.org:443\",\"last_seen\":\"2026-12-30T10:01:00Z\",\"proxy_type\":\"forward\",\"reason\":\"No matching allow rule (default deny)\",\"rule\":\"default deny\",\"since\":\"2026-12-30T09:58:00Z\"}}";
    var blocked = try parseEventLine(allocator, real_blocked);
    defer blocked.deinit(allocator);
    try std.testing.expectEqualStrings("policy.network", blocked.event_type);
    try std.testing.expectEqualStrings("blocked", blocked.action.?);
    try std.testing.expectEqualStrings("evt-net-1", blocked.id.?);
    try std.testing.expectEqualStrings("claude-demo", blocked.sandbox_name.?);
    try std.testing.expectEqualStrings("2026-12-30T10:01:00Z", blocked.timestamp.?);
    try std.testing.expectEqual(@as(?u64, 9), blocked.seq);
    try std.testing.expectEqualStrings("deb.debian.org:443", blocked.host.?);
    try std.testing.expectEqual(@as(?u64, 3), blocked.count);
    try std.testing.expectEqualStrings("No matching allow rule (default deny)", blocked.message.?);
    try std.testing.expect(blocked.port == null);
    try std.testing.expect(blocked.protocol == null);

    var zero_count = try parseEventLine(allocator, "{\"type\":\"policy.network\",\"action\":\"blocked\",\"data\":{\"host\":\"h:443\",\"count\":0}}");
    defer zero_count.deinit(allocator);
    try std.testing.expectEqual(@as(?u64, 0), zero_count.count);

    try std.testing.expectError(error.InvalidFieldType, parseEventLine(allocator, "{\"type\":\"policy.network\",\"action\":\"blocked\",\"data\":{\"host\":\"h:443\",\"count\":-1}}"));
    try std.testing.expectError(error.InvalidFieldType, parseEventLine(allocator, "{\"type\":\"policy.network\",\"action\":\"blocked\",\"data\":{\"host\":\"h:443\",\"count\":\"3\"}}"));
    try std.testing.expectError(error.InvalidFieldType, parseEventLine(allocator, "{\"type\":\"policy.network\",\"action\":\"blocked\",\"data\":{\"host\":\"h:443\",\"count\":1.5}}"));
}

test "SBX-BCK-001.I8 parsers treat Go null slices as empty" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const allocator = std.testing.allocator;

    const ls_items = try parseLs(allocator, "[{\"name\":\"s\",\"agent\":\"a\",\"status\":\"stopped\",\"workspaces\":null,\"ports\":null}]");
    defer backend.freeItems(backend.SandboxInfo, allocator, ls_items);
    try std.testing.expectEqual(@as(usize, 0), ls_items[0].workspaces.len);
    try std.testing.expectEqual(@as(usize, 0), ls_items[0].ports.len);

    const log_items = try parsePolicyLog(allocator, "{\"updated_at\":null,\"allowed\":null,\"blocked\":null}");
    defer backend.freeItems(backend.NetworkLogEntry, allocator, log_items);
    try std.testing.expectEqual(@as(usize, 0), log_items.len);

    const policy_items = try parsePolicyLs(allocator, "{\"rules\":[{\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":null}]}");
    defer backend.freeItems(backend.PolicyRule, allocator, policy_items);
    try std.testing.expectEqual(@as(usize, 0), policy_items[0].resources.len);

    const approval_items = try parseApprovalLs(allocator, "[{\"id\":\"a\",\"title\":\"t\",\"options\":null}]");
    defer backend.freeItems(backend.ApprovalRequest, allocator, approval_items);
    try std.testing.expectEqual(@as(usize, 0), approval_items[0].options.len);

    const secret_items = try parseSecretLs(allocator, "{\"secrets\":null,\"custom_secrets\":null,\"shadowed_services\":null,\"env_only_count\":0}");
    defer backend.freeItems(backend.SecretEntry, allocator, secret_items);
    try std.testing.expectEqual(@as(usize, 0), secret_items.len);

    var event = try parseEventLine(allocator, "{\"type\":\"daemon.started\",\"data\":null}");
    defer event.deinit(allocator);
    try std.testing.expect(event.sandbox_name == null);
    try std.testing.expect(event.host == null);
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
    try std.testing.expectError(error.MissingField, parsePolicyLs(std.testing.allocator, "[{\"decision\":\"allow\"}]"));
    try std.testing.expectError(error.MissingField, parseApprovalLs(std.testing.allocator, "{\"approvals\":[{\"id\":\"a\",\"sandbox_name\":\"s\"}]}"));
    try std.testing.expectError(error.MissingField, parseApprovalLs(std.testing.allocator, "[{\"id\":\"a\",\"title\":\"t\"}]"));
    try std.testing.expectError(error.MissingField, parseSecretLs(std.testing.allocator, "{\"secrets\":[{\"scope\":\"global\"}]}"));
}

test "SBX-BCK-001.E2 invalid field types return InvalidFieldType" {
    // @test(SBX-BCK-001.E2#f1627030)
    try std.testing.expectError(error.InvalidFieldType, parseLs(std.testing.allocator, "{\"sandboxes\":42}"));
    try std.testing.expectError(error.InvalidFieldType, parseLs(std.testing.allocator, "[{\"name\":1,\"agent\":\"claude\",\"status\":\"running\"}]"));
    try std.testing.expectError(error.InvalidFieldType, parseLs(std.testing.allocator, "[{\"name\":\"s\",\"agent\":\"claude\",\"status\":\"running\",\"ports\":\"bad\"}]"));
    try std.testing.expectError(error.InvalidFieldType, parseLs(std.testing.allocator, "[{\"name\":\"s\",\"agent\":\"claude\",\"status\":\"running\",\"ports\":[{\"host_port\":\"bad\"}]}]"));
    try std.testing.expectError(error.InvalidFieldType, parsePolicyLog(std.testing.allocator, "{\"allowed\":\"bad\"}"));
    try std.testing.expectError(error.InvalidFieldType, parsePolicyLog(std.testing.allocator, "{\"blocked\":[{\"host\":\"x\",\"count\":\"bad\"}]}"));
    try std.testing.expectError(error.InvalidFieldType, parsePolicyLog(std.testing.allocator, "{\"blocked\":[{\"host\":\"x\",\"count\":-1}]}"));
    try std.testing.expectError(error.InvalidFieldType, parsePolicyLs(std.testing.allocator, "[{\"decision\":\"maybe\",\"resource_type\":\"network\",\"resources\":[\"h\"]}]"));
    try std.testing.expectError(error.InvalidFieldType, parsePolicyLs(std.testing.allocator, "[{\"decision\":\"allow\",\"resource_type\":\"network\",\"resources\":\"h\"}]"));
    try std.testing.expectError(error.InvalidFieldType, parsePolicyLs(std.testing.allocator, "[{\"decision\":\"allow\",\"resource_type\":\"network\",\"resources\":[],\"editable\":\"yes\"}]"));
    try std.testing.expectError(error.InvalidFieldType, parseApprovalLs(std.testing.allocator, "[{\"id\":\"a\",\"title\":\"t\",\"options\":{}}]"));
    try std.testing.expectError(error.InvalidFieldType, parseSecretLs(std.testing.allocator, "{\"secrets\":[{\"name\":7}]}"));
    try std.testing.expectError(error.InvalidFieldType, parseSecretLs(std.testing.allocator, "{\"secrets\":[{\"name\":\"x\",\"hosts\":\"bad\"}]}"));
    try std.testing.expectError(error.InvalidFieldType, parseSecretLs(std.testing.allocator, "{\"secrets\":[],\"custom_secrets\":42}"));
    try std.testing.expectError(error.InvalidFieldType, parseEventLine(std.testing.allocator, "{\"type\":\"x\",\"sandbox_name\":1}"));
    try std.testing.expectError(error.InvalidFieldType, parseEventLine(std.testing.allocator, "{\"type\":\"x\",\"data\":{\"port\":99999}}"));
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

test "SBX-BCK-001.I8 I9 SKL-MGT-001.I1 parses skills ls fixture and null arrays" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    // @test(SBX-BCK-001.I9#21cbe7de)
    // @test(SKL-MGT-001.I1#6e61a526)
    const input = try readFixture(std.testing.allocator, "testdata/sbx/json/skills_ls.json");
    defer std.testing.allocator.free(input);

    var list = try parseSkillsLs(std.testing.allocator, input);
    defer list.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("/tmp/sbx-skills-cap/sandboxes/sandboxes/agent-skills", list.store);
    try std.testing.expectEqual(@as(usize, 2), list.skills.len);
    try std.testing.expectEqualStrings("frontend-design", list.skills[0]);
    try std.testing.expectEqualStrings("pdf", list.skills[1]);

    var empty = try parseSkillsLs(std.testing.allocator, "{\"store\":\"/tmp/store\",\"skills\":null}");
    defer empty.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("/tmp/store", empty.store);
    try std.testing.expectEqual(@as(usize, 0), empty.skills.len);

    try std.testing.expectError(error.MissingField, parseSkillsLs(std.testing.allocator, "{\"skills\":[]}"));
    try std.testing.expectError(error.MissingField, parseSkillsLs(std.testing.allocator, "{\"store\":\"/tmp\"}"));
    try std.testing.expectError(error.InvalidFieldType, parseSkillsLs(std.testing.allocator, "{\"store\":1,\"skills\":[]}"));
    try std.testing.expectError(error.InvalidFieldType, parseSkillsLs(std.testing.allocator, "{\"store\":\"/tmp\",\"skills\":[1]}"));
    try std.testing.expectError(error.MalformedJson, parseSkillsLs(std.testing.allocator, "{bad"));
}

test "SBX-BCK-001.I6 parses policy profile names defensively" {
    // @test(SBX-BCK-001.I6#54ebad31)
    const profiles = try parsePolicyProfiles(std.testing.allocator, "{\"profiles\":[{\"name\":\"developer\"},{\"name\":\"reviewer\"}]}");
    defer backend.freeItems(backend.PolicyProfile, std.testing.allocator, profiles);
    try std.testing.expectEqual(@as(usize, 2), profiles.len);
    try std.testing.expectEqualStrings("developer", profiles[0].name);
    try std.testing.expectEqualStrings("reviewer", profiles[1].name);

    const from_strings = try parsePolicyProfiles(std.testing.allocator, "[\"developer\",\"reviewer\"]");
    defer backend.freeItems(backend.PolicyProfile, std.testing.allocator, from_strings);
    try std.testing.expectEqual(@as(usize, 2), from_strings.len);
    try std.testing.expectEqualStrings("reviewer", from_strings[1].name);

    const empty = try parsePolicyProfiles(std.testing.allocator, "{\"profiles\":null}");
    defer backend.freeItems(backend.PolicyProfile, std.testing.allocator, empty);
    try std.testing.expectEqual(@as(usize, 0), empty.len);

    try std.testing.expectError(error.MissingField, parsePolicyProfiles(std.testing.allocator, "{\"profiles\":[{}]}"));
    try std.testing.expectError(error.InvalidFieldType, parsePolicyProfiles(std.testing.allocator, "{\"profiles\":[42]}"));
}

test "SBX-BCK-001.I8 I4 parses recorded proc stats fixture and computes metrics" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    // @test(SBX-BCK-001.I4#87cdf54f)
    const input = try readFixture(std.testing.allocator, "testdata/sbx/proc_stats.txt");
    defer std.testing.allocator.free(input);
    const sample = try parseProcStats(input);
    try std.testing.expectEqual(@as(u64, 2667 + 0 + 890 + 1083547 + 49 + 0 + 191 + 390), sample.cpu_total);
    try std.testing.expectEqual(@as(u64, 1083547 + 49), sample.cpu_idle);
    try std.testing.expectEqual(@as(u64, 15964600), sample.mem_total_kb);
    try std.testing.expectEqual(@as(u64, 15351496), sample.mem_available_kb);

    const next = backend.VmProcSample{
        .cpu_total = sample.cpu_total + 100,
        .cpu_idle = sample.cpu_idle + 75,
        .mem_total_kb = sample.mem_total_kb,
        .mem_available_kb = sample.mem_total_kb / 2,
    };
    const metrics = backend.computeVmMetrics(sample, next);
    try std.testing.expectApproxEqAbs(@as(f32, 25.0), metrics.cpu_percent, 0.001);
    try std.testing.expectEqual(@as(u64, 7982300), metrics.mem_used_kb);
    try std.testing.expectEqual(@as(u64, 7982300 * 1024), metrics.mem_used_bytes);
    try std.testing.expectEqual(@as(u64, 15964600 * 1024), metrics.mem_total_bytes);

    const flat = backend.computeVmMetrics(sample, sample);
    try std.testing.expectEqual(@as(f32, 0.0), flat.cpu_percent);
    const reset = backend.computeVmMetrics(next, sample);
    try std.testing.expectEqual(@as(f32, 0.0), reset.cpu_percent);

    // MemFree is used only when MemAvailable is absent; MemAvailable wins when both exist.
    const mem_free_fallback = try parseProcStats("cpu 1 2 3 4\nMemTotal: 1000 kB\nMemFree: 400 kB\n");
    try std.testing.expectEqual(@as(u64, 400), mem_free_fallback.mem_available_kb);
    const mem_available_preferred = try parseProcStats("cpu 1 2 3 4\nMemTotal: 1000 kB\nMemFree: 400 kB\nMemAvailable: 600 kB\n");
    try std.testing.expectEqual(@as(u64, 600), mem_available_preferred.mem_available_kb);

    try std.testing.expectError(error.MalformedProcStats, parseProcStats("garbage"));
    try std.testing.expectError(error.MalformedProcStats, parseProcStats("cpu 1 2 3 4\nMemTotal: 1 kB\n"));
    try std.testing.expectError(error.MalformedProcStats, parseProcStats("cpu 1 2 3 4\nMemTotal: 1 MB\nMemAvailable: 1 kB\n"));
    try std.testing.expectError(error.MalformedProcStats, parseProcStats("cpu 1 2 3 4\nMemTotal: 1 kB\nMemFree: 1 MB\n"));
    try std.testing.expectError(error.MalformedProcStats, parseProcStats("cpu a 2 3 4\nMemTotal: 1 kB\nMemAvailable: 1 kB\n"));
}

test "SBX-BCK-001.E2 skills and profile parsers free partial allocations on OOM" {
    // @test(SBX-BCK-001.E2#f1627030)
    const Impl = struct {
        fn run(allocator: Allocator) !void {
            var list = try parseSkillsLs(allocator, "{\"store\":\"/tmp/store\",\"skills\":[\"frontend-design\",\"pdf\"]}");
            list.deinit(allocator);
            const profiles = try parsePolicyProfiles(allocator, "{\"profiles\":[{\"name\":\"developer\"},{\"name\":\"reviewer\"}]}");
            backend.freeItems(backend.PolicyProfile, allocator, profiles);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "SBX-BCK-001.E2 parsers free partial allocations on OOM" {
    // @test(SBX-BCK-001.E2#f1627030)
    const Impl = struct {
        fn run(allocator: Allocator) !void {
            const ls_json = "[{\"name\":\"claude-demo\",\"id\":\"sbx-123\",\"agent\":\"claude\",\"status\":\"running\",\"workspaces\":[\"/work/demo\",\"/work/shared\"],\"ports\":[{\"host_ip\":\"127.0.0.1\",\"host_port\":8080,\"sandbox_port\":80,\"protocol\":\"tcp\",\"url\":\"http://localhost:8080\",\"name\":\"web\"}]}]";
            const ls_items = try parseLs(allocator, ls_json);
            backend.freeItems(backend.SandboxInfo, allocator, ls_items);

            const log_json = "{\"updated_at\":\"2026-12-29T10:00:00Z\",\"allowed\":[{\"host\":\"api.example.com\",\"sandbox_id\":\"sbx-123\",\"proxy_type\":\"mitm\",\"rule\":\"allow\",\"reason\":\"ok\",\"count\":2,\"first_seen\":\"a\",\"last_seen\":\"b\"}],\"blocked\":[{\"host\":\"ads.example.com\",\"count\":1}]}";
            const log_items = try parsePolicyLog(allocator, log_json);
            backend.freeItems(backend.NetworkLogEntry, allocator, log_items);

            const policy_json = "{\"rules\":[{\"id\":\"rule-42\",\"policy_id\":\"local\",\"policy_name\":\"local\",\"scope\":\"sandbox\",\"applies_to\":\"claude-demo\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"api.example.com\",\"cdn.example.com\"],\"origin\":\"local\",\"layer\":\"user\",\"status\":\"active\",\"editable\":true,\"sandbox_id\":\"sbx-123\",\"provenance\":{\"created_via\":\"added\",\"source\":\"cli\"}}]}";
            const policy_items = try parsePolicyLs(allocator, policy_json);
            backend.freeItems(backend.PolicyRule, allocator, policy_items);

            const approval_json = "[{\"id\":\"apr-1\",\"title\":\"Allow\",\"detail\":\"detail\",\"sandbox_name\":\"claude-demo\",\"created_at\":\"2026-12-29T10:00:00Z\",\"options\":[{\"id\":\"opt-1\",\"label\":\"Allow once\"},{\"id\":\"opt-2\",\"label\":\"Dismiss\"}]}]";
            const approval_items = try parseApprovalLs(allocator, approval_json);
            backend.freeItems(backend.ApprovalRequest, allocator, approval_items);

            const secret_json = "{\"secrets\":[{\"scope\":\"global\",\"type\":\"service\",\"name\":\"openrouter\",\"kind\":\"static\",\"secret\":\"(stored)\"},{\"scope\":\"sandbox\",\"type\":\"service\",\"name\":\"anthropic\",\"kind\":\"command\",\"source\":\"/usr/bin/helper\",\"refresh\":\"30m\",\"hosts\":[\"api.anthropic.com\"]}],\"custom_secrets\":[{\"scope\":\"sandbox\",\"targets\":[\"api.example.com\"],\"env\":\"API_TOKEN\",\"placeholder\":\"ph\",\"kind\":\"command\",\"source\":\"/usr/bin/gh token\",\"refresh\":\"1h\"}],\"shadowed_services\":[],\"env_only_count\":0}";
            const secret_items = try parseSecretLs(allocator, secret_json);
            backend.freeItems(backend.SecretEntry, allocator, secret_items);

            const events_json = "{\"id\":\"evt-1\",\"type\":\"network.blocked\",\"action\":\"blocked\",\"timestamp\":\"t\",\"created_at\":\"c\",\"seq\":1,\"sandbox_id\":\"sbx-123\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"registry.npmjs.org\",\"port\":443,\"protocol\":\"tcp\",\"message\":\"blocked\"}}\n";
            const event_items = try parseEvents(allocator, events_json);
            backend.freeItems(backend.Event, allocator, event_items);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "REVIEW-BUG sandbox parseLs/parseApprovalLs use deinitialized list in OOM errdefer" {
    const ls = "[{\"name\":\"a\",\"agent\":\"b\",\"status\":\"c\"},{\"name\":\"d\",\"agent\":\"e\",\"status\":\"f\"}]";
    const ap = "[{\"id\":\"a\",\"title\":\"t\",\"options\":[]},{\"id\":\"b\",\"title\":\"u\",\"options\":[]}]";
    const Impl = struct {
        fn run(a: Allocator, ls_json: []const u8, ap_json: []const u8) !void {
            if (parseLs(a, ls_json)) |items| {
                backend.freeItems(backend.SandboxInfo, a, items);
            } else |e| {
                return e;
            }
            if (parseApprovalLs(a, ap_json)) |items| {
                backend.freeItems(backend.ApprovalRequest, a, items);
            } else |e| {
                return e;
            }
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{ ls, ap });
}

test "REVIEW-BUG sandbox parseProcStats accepts malformed keys and trailing tokens" {
    try std.testing.expectError(
        error.MalformedProcStats,
        parseProcStats("cpu 1 2 3 4\nMemTotal:junk 1000 kB\nMemAvailable:junk 500 kB\n"),
    );
    try std.testing.expectError(
        error.MalformedProcStats,
        parseProcStats("cpu 1 2 3 4\nMemTotal: 1000 kB junk\nMemAvailable: 500 kB\n"),
    );
}
