const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");

/// Scope classification of a `sbx v0.54.1` policy rule.
pub const RuleScope = enum { sandbox, global, org, kit };

/// Explicit error set for network policy operations.
pub const Error = security.input.ValidationError || security.authz.AuthorizationError || error{
    OutOfMemory,
    BackendFailed,
    Conflict,
    NonRemovableRule,
    InvalidRuleId,
};

/// Classify a policy rule's effective scope.
pub fn classifyScope(rule: *const sandbox.backend.PolicyRule) RuleScope {
    if (rule.provenance) |prov| {
        if (prov.created_via) |via| {
            if (std.mem.eql(u8, via, "provisioned")) return .kit;
        }
    }
    if (rule.scope) |scope| {
        if (std.mem.eql(u8, scope, "kit")) return .kit;
    }
    if (rule.policy_name) |name| {
        if (std.mem.startsWith(u8, name, "kit:")) return .kit;
    }
    if (rule.id) |id| {
        if (std.mem.startsWith(u8, id, "kit:")) return .kit;
    }
    if (rule.scope) |scope| {
        if (std.mem.eql(u8, scope, "org")) return .org;
    }
    if (rule.layer) |layer| {
        if (std.mem.eql(u8, layer, "org")) return .org;
    }
    if (rule.scope) |scope| {
        if (std.mem.eql(u8, scope, "global")) return .global;
    }
    if (rule.scope) |scope| {
        if (std.mem.eql(u8, scope, "sandbox") or std.mem.startsWith(u8, scope, "sandbox:")) return .sandbox;
    }
    return .global;
}

fn ruleBelongsToSandbox(rule: *const sandbox.backend.PolicyRule, active_sandbox: []const u8) bool {
    const scope = rule.scope orelse return false;
    if (std.mem.startsWith(u8, scope, "sandbox:")) {
        return std.mem.eql(u8, scope["sandbox:".len..], active_sandbox);
    }
    if (!std.mem.eql(u8, scope, "sandbox")) return false;

    var specified = false;
    if (rule.applies_to) |applies| {
        if (applies.len > 0 and !std.mem.eql(u8, applies, "*") and !std.mem.eql(u8, applies, "all")) {
            specified = true;
            if (std.mem.startsWith(u8, applies, "sandbox:")) {
                if (std.mem.eql(u8, applies["sandbox:".len..], active_sandbox)) return true;
            } else if (std.mem.eql(u8, applies, active_sandbox)) {
                return true;
            }
        }
    }
    if (rule.sandbox_id) |id| {
        if (id.len > 0) {
            specified = true;
            if (std.mem.eql(u8, id, active_sandbox)) return true;
        }
    }
    return !specified;
}

/// True only for editable sandbox-scoped network rules on `active_sandbox`.
pub fn isRemovableSandboxNetworkRule(rule: *const sandbox.backend.PolicyRule, active_sandbox: []const u8) bool {
    if (classifyScope(rule) != .sandbox) return false;
    if (!rule.editable) return false;
    if (!std.mem.eql(u8, rule.resource_type, "network")) return false;
    return ruleBelongsToSandbox(rule, active_sandbox);
}

const HostParts = struct {
    host: []const u8,
    port: ?u16,
};

fn parseHostPort(raw: []const u8) HostParts {
    if (raw.len == 0) return .{ .host = raw, .port = null };
    if (raw[0] == '[') {
        if (std.mem.indexOfScalar(u8, raw, ']')) |close| {
            if (close + 1 < raw.len and raw[close + 1] == ':') {
                const port_text = raw[close + 2 ..];
                if (port_text.len > 0) {
                    var digits = true;
                    for (port_text) |c| {
                        if (!std.ascii.isDigit(c)) {
                            digits = false;
                            break;
                        }
                    }
                    if (digits) {
                        const port = std.fmt.parseInt(u16, port_text, 10) catch null;
                        return .{ .host = raw[0 .. close + 1], .port = port };
                    }
                }
            }
            return .{ .host = raw, .port = null };
        }
        return .{ .host = raw, .port = null };
    }
    const colon_index = std.mem.lastIndexOfScalar(u8, raw, ':') orelse return .{ .host = raw, .port = null };
    if (std.mem.indexOfScalar(u8, raw[0..colon_index], ':') != null) {
        return .{ .host = raw, .port = null };
    }
    const suffix = raw[colon_index + 1 ..];
    if (suffix.len == 0) return .{ .host = raw, .port = null };
    var all_digits = true;
    for (suffix) |c| {
        if (!std.ascii.isDigit(c)) {
            all_digits = false;
            break;
        }
    }
    if (!all_digits) return .{ .host = raw, .port = null };
    const port = std.fmt.parseInt(u16, suffix, 10) catch return .{ .host = raw[0..colon_index], .port = null };
    return .{ .host = raw[0..colon_index], .port = port };
}

fn asciiEndsWithIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len > haystack.len) return false;
    return std.ascii.eqlIgnoreCase(haystack[haystack.len - needle.len ..], needle);
}

fn globMatchesHost(pattern: []const u8, host: []const u8) bool {
    if (pattern.len == 0) return host.len == 0;
    var p: usize = 0;
    var h: usize = 0;
    var star_p: ?usize = null;
    var star_h: usize = 0;
    while (h < host.len) {
        if (p < pattern.len and (pattern[p] == '?' or std.ascii.eqlIgnoreCase(pattern[p .. p + 1], host[h .. h + 1]))) {
            p += 1;
            h += 1;
        } else if (p < pattern.len and pattern[p] == '*') {
            star_p = p;
            p += 1;
            star_h = h;
        } else if (star_p) |sp| {
            p = sp + 1;
            star_h += 1;
            h = star_h;
        } else {
            return false;
        }
    }
    while (p < pattern.len and pattern[p] == '*') : (p += 1) {}
    return p == pattern.len;
}

fn hostPatternMatches(pattern_in: []const u8, host_in: []const u8) bool {
    if (pattern_in.len == 0 or host_in.len == 0) return false;
    if (std.mem.eql(u8, pattern_in, "**") or std.mem.eql(u8, pattern_in, "*")) return true;
    if (std.mem.startsWith(u8, pattern_in, "**.")) {
        const suffix = pattern_in[3..];
        if (std.ascii.eqlIgnoreCase(host_in, suffix)) return true;
        if (host_in.len > suffix.len + 1 and host_in[host_in.len - suffix.len - 1] == '.') {
            return asciiEndsWithIgnoreCase(host_in, suffix);
        }
        return false;
    }
    if (std.mem.startsWith(u8, pattern_in, "*.")) {
        const suffix = pattern_in[2..];
        if (host_in.len <= suffix.len + 1) return false;
        return host_in[host_in.len - suffix.len - 1] == '.' and asciiEndsWithIgnoreCase(host_in, suffix);
    }
    if (std.mem.indexOfAny(u8, pattern_in, "*?") != null) {
        return globMatchesHost(pattern_in, host_in);
    }
    return std.ascii.eqlIgnoreCase(pattern_in, host_in);
}

fn resourceMatchesHost(resource: []const u8, host: []const u8) bool {
    if (resource.len == 0 or host.len == 0) return false;
    const pattern = parseHostPort(resource);
    const target = parseHostPort(host);
    if (pattern.port != null and target.port != null and pattern.port.? != target.port.?) return false;
    return hostPatternMatches(pattern.host, target.host);
}

fn ruleMatchesHost(rule: *const sandbox.backend.PolicyRule, host: []const u8) bool {
    for (rule.resources) |resource| {
        if (resourceMatchesHost(resource, host)) return true;
    }
    return false;
}

/// True when an outer (global/org/kit) deny network rule matches `host`.
/// @implements(NET-POL-001.I4#a3e5e0fb)
pub fn isShadowedByOuterDeny(rules: []const sandbox.backend.PolicyRule, host: []const u8) bool {
    for (rules) |*rule| {
        if (classifyScope(rule) == .sandbox) continue;
        if (!std.ascii.eqlIgnoreCase(rule.decision, "deny")) continue;
        if (!std.mem.eql(u8, rule.resource_type, "network")) continue;
        if (rule.status) |status| {
            if (!std.ascii.eqlIgnoreCase(status, "active")) continue;
        }
        if (ruleMatchesHost(rule, host)) return true;
    }
    return false;
}

fn isConflictBackendError(be: *const sandbox.backend.BackendError) bool {
    const stderr = be.sanitizedStderr();
    if (stderr.len == 0) return false;
    const needles = [_][]const u8{ "opposite", "conflict", "already", "refused", "same scope" };
    for (needles) |needle| {
        var i: usize = 0;
        while (i + needle.len <= stderr.len) : (i += 1) {
            if (std.ascii.eqlIgnoreCase(stderr[i .. i + needle.len], needle)) return true;
        }
    }
    return false;
}

fn mapBackendError(be: *const sandbox.backend.BackendError) Error {
    if (isConflictBackendError(be)) return error.Conflict;
    return error.BackendFailed;
}

fn handleBackendError(allocator: std.mem.Allocator, be_val: sandbox.backend.BackendError, message_out: ?*?[]u8) Error {
    var be = be_val;
    defer be.deinit(allocator);
    if (message_out) |slot| {
        const stderr = be.sanitizedStderr();
        if (stderr.len > 0) {
            const clean = security.display.sanitizeUiText(allocator, stderr) catch null;
            if (clean) |text| {
                if (slot.*) |old| allocator.free(old);
                slot.* = text;
            }
        }
    }
    return mapBackendError(&be);
}

fn freeOwnedBackendError(allocator: std.mem.Allocator, be_val: sandbox.backend.BackendError) Error!void {
    return handleBackendError(allocator, be_val, null);
}

/// Allow `host` for the active sandbox only (requires explicit host-user key origin).
/// @implements(NET-POL-001.I1#3f7471d6)
/// @implements(NET-POL-001.I3#6b8b9d92)
/// @implements(NET-POL-001.S1#b9ae69c5)
pub fn allowHost(
    allocator: std.mem.Allocator,
    backend: sandbox.backend.SbxBackend,
    sandbox_name: []const u8,
    host: []const u8,
    origin: security.authz.Origin,
) Error!void {
    return allowHostWithMessage(allocator, backend, sandbox_name, host, origin, null);
}

/// Dialog helper: allow `host` and capture sanitized backend error diagnostics.
pub fn allowHostWithMessage(
    allocator: std.mem.Allocator,
    backend: sandbox.backend.SbxBackend,
    sandbox_name: []const u8,
    host: []const u8,
    origin: security.authz.Origin,
    message_out: ?*?[]u8,
) Error!void {
    _ = try security.authz.authorize(origin, .network_allow);
    try security.input.validateSandboxName(sandbox_name);
    try security.input.validateHostname(host);
    switch (backend.allowNetwork(allocator, sandbox_name, host)) {
        .ok => return,
        .err => |be_val| return handleBackendError(allocator, be_val, message_out),
    }
}

/// Deny `host` for the active sandbox only (requires explicit host-user key origin).
/// @implements(NET-POL-001.I2#25cfe3cc)
/// @implements(NET-POL-001.I3#6b8b9d92)
/// @implements(NET-POL-001.S2#92b4d3dc)
pub fn denyHost(
    allocator: std.mem.Allocator,
    backend: sandbox.backend.SbxBackend,
    sandbox_name: []const u8,
    host: []const u8,
    origin: security.authz.Origin,
) Error!void {
    return denyHostWithMessage(allocator, backend, sandbox_name, host, origin, null);
}

/// Dialog helper: deny `host` and capture sanitized backend error diagnostics.
pub fn denyHostWithMessage(
    allocator: std.mem.Allocator,
    backend: sandbox.backend.SbxBackend,
    sandbox_name: []const u8,
    host: []const u8,
    origin: security.authz.Origin,
    message_out: ?*?[]u8,
) Error!void {
    _ = try security.authz.authorize(origin, .network_deny);
    try security.input.validateSandboxName(sandbox_name);
    try security.input.validateHostname(host);
    switch (backend.denyNetwork(allocator, sandbox_name, host)) {
        .ok => return,
        .err => |be_val| return handleBackendError(allocator, be_val, message_out),
    }
}

/// Find removable sandbox-scoped local network rules for `host` with the
/// opposite decision of `target_decision`.
/// @implements(NET-POL-001.I5#5f8c6eb9)
pub fn findOppositeSandboxRules(
    allocator: std.mem.Allocator,
    rules: []const sandbox.backend.PolicyRule,
    active_sandbox: []const u8,
    host: []const u8,
    target_decision: sandbox.backend.Decision,
) Error![]const *const sandbox.backend.PolicyRule {
    var found: std.ArrayListUnmanaged(*const sandbox.backend.PolicyRule) = .empty;
    errdefer found.deinit(allocator);
    for (rules) |*rule| {
        if (!isRemovableSandboxNetworkRule(rule, active_sandbox)) continue;
        const rule_is_deny = std.ascii.eqlIgnoreCase(rule.decision, "deny");
        const opposite = switch (target_decision) {
            .allow => rule_is_deny,
            .deny => !rule_is_deny,
        };
        if (!opposite) continue;
        if (!ruleMatchesHost(rule, host)) continue;
        found.append(allocator, rule) catch return error.OutOfMemory;
    }
    const out = allocator.alloc(*const sandbox.backend.PolicyRule, found.items.len) catch return error.OutOfMemory;
    @memcpy(out, found.items);
    found.deinit(allocator);
    return out;
}

fn resolveConflictAndRetryImpl(
    allocator: std.mem.Allocator,
    backend: sandbox.backend.SbxBackend,
    sandbox_name: []const u8,
    host: []const u8,
    target_decision: sandbox.backend.Decision,
    opposite_rules: []const *const sandbox.backend.PolicyRule,
    origin: security.authz.Origin,
    refresh: bool,
) Error!void {
    const action: security.authz.UserAction = switch (target_decision) {
        .allow => .network_allow,
        .deny => .network_deny,
    };
    _ = try security.authz.authorize(origin, action);
    try security.input.validateSandboxName(sandbox_name);
    try security.input.validateHostname(host);

    for (opposite_rules) |rule| {
        if (rule.id) |id| try security.input.validatePolicyRuleId(id);
    }
    for (opposite_rules) |rule| {
        const selector: sandbox.backend.RemoveRuleSelector = if (rule.id) |id|
            .{ .id = id }
        else
            .{ .resource = host };
        switch (backend.removeNetworkRule(allocator, sandbox_name, selector)) {
            .ok => {},
            .err => |be_val| return freeOwnedBackendError(allocator, be_val),
        }
    }

    switch (target_decision) {
        .allow => try allowHost(allocator, backend, sandbox_name, host, origin),
        .deny => try denyHost(allocator, backend, sandbox_name, host, origin),
    }

    if (refresh) {
        switch (backend.listPolicies(allocator, sandbox_name)) {
            .ok => |rules| sandbox.backend.freeItems(sandbox.backend.PolicyRule, allocator, rules),
            .err => |be_val| return freeOwnedBackendError(allocator, be_val),
        }
    }
}

/// After explicit host-user confirmation, remove all opposite rules and retry.
/// @implements(NET-POL-001.I5#5f8c6eb9)
/// @implements(NET-POL-001.S3#daa9da5f)
pub fn resolveConflictAndRetry(
    allocator: std.mem.Allocator,
    backend: sandbox.backend.SbxBackend,
    sandbox_name: []const u8,
    host: []const u8,
    target_decision: sandbox.backend.Decision,
    opposite_rules: []const *const sandbox.backend.PolicyRule,
    origin: security.authz.Origin,
) Error!void {
    return resolveConflictAndRetryImpl(allocator, backend, sandbox_name, host, target_decision, opposite_rules, origin, true);
}

/// Internal dialog helper: resolve conflict and retry without its own policy ls
/// refresh so the dialog can refresh rules, logs and approvals in one pass.
pub fn resolveConflictAndRetryNoRefresh(
    allocator: std.mem.Allocator,
    backend: sandbox.backend.SbxBackend,
    sandbox_name: []const u8,
    host: []const u8,
    target_decision: sandbox.backend.Decision,
    opposite_rules: []const *const sandbox.backend.PolicyRule,
    origin: security.authz.Origin,
) Error!void {
    return resolveConflictAndRetryImpl(allocator, backend, sandbox_name, host, target_decision, opposite_rules, origin, false);
}

/// Remove a confirmed removable sandbox network rule inline.
/// @implements(NET-POL-001.I8#b340ad02)
/// @implements(NET-POL-001.I5#5f8c6eb9)
pub fn removeRule(
    allocator: std.mem.Allocator,
    backend: sandbox.backend.SbxBackend,
    sandbox_name: []const u8,
    rule: *const sandbox.backend.PolicyRule,
    origin: security.authz.Origin,
) Error!void {
    _ = try security.authz.authorize(origin, .network_deny);
    try security.input.validateSandboxName(sandbox_name);
    if (!isRemovableSandboxNetworkRule(rule, sandbox_name)) return error.NonRemovableRule;
    const id = rule.id orelse return error.InvalidRuleId;
    try security.input.validatePolicyRuleId(id);
    switch (backend.removeNetworkRule(allocator, sandbox_name, .{ .id = id })) {
        .ok => return,
        .err => |be_val| return freeOwnedBackendError(allocator, be_val),
    }
}

fn readFixture(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
}

test "NET-POL-001.I4 ground-truth policy ls classifies scopes and removable sandbox rules" {
    // @test(NET-POL-001.I4#a3e5e0fb)
    // @test(NET-POL-001.I8#b340ad02)
    const allocator = std.testing.allocator;
    const json = try readFixture(allocator, "testdata/sbx/json/real_v054_policy_ls.json");
    defer allocator.free(json);
    const rules = try sandbox.json_parsers.parsePolicyLs(allocator, json);
    defer sandbox.backend.freeItems(sandbox.backend.PolicyRule, allocator, rules);

    var kit_rule: ?*const sandbox.backend.PolicyRule = null;
    var added_rule: ?*const sandbox.backend.PolicyRule = null;
    var fs_rule: ?*const sandbox.backend.PolicyRule = null;
    var deny_all: ?*const sandbox.backend.PolicyRule = null;
    for (rules) |*rule| {
        if (rule.provenance) |prov| {
            if (prov.created_via) |via| {
                if (std.mem.eql(u8, via, "provisioned")) kit_rule = rule;
            }
        }
        if (std.mem.eql(u8, rule.decision, "allow") and rule.editable and std.mem.eql(u8, rule.resource_type, "network")) added_rule = rule;
        if (std.mem.eql(u8, rule.resource_type, "filesystem:read")) fs_rule = rule;
        if (std.mem.eql(u8, rule.decision, "deny") and std.mem.eql(u8, rule.resource_type, "network")) deny_all = rule;
    }
    try std.testing.expect(kit_rule != null);
    try std.testing.expect(added_rule != null);
    try std.testing.expect(fs_rule != null);
    try std.testing.expect(deny_all != null);

    try std.testing.expectEqual(RuleScope.kit, classifyScope(kit_rule.?));
    try std.testing.expect(!isRemovableSandboxNetworkRule(kit_rule.?, "opencode-perithek"));
    try std.testing.expectEqual(RuleScope.sandbox, classifyScope(added_rule.?));
    try std.testing.expect(isRemovableSandboxNetworkRule(added_rule.?, "opencode-perithek"));
    try std.testing.expect(!isRemovableSandboxNetworkRule(added_rule.?, "other-sandbox"));
    try std.testing.expectEqual(RuleScope.global, classifyScope(fs_rule.?));
    try std.testing.expect(!isRemovableSandboxNetworkRule(fs_rule.?, "opencode-perithek"));
    try std.testing.expectEqual(RuleScope.global, classifyScope(deny_all.?));
    try std.testing.expect(isShadowedByOuterDeny(rules, "api.example.com:443"));
    try std.testing.expect(isShadowedByOuterDeny(rules, "registry.npmjs.org"));
    try std.testing.expect(!isShadowedByOuterDeny(rules[0..2], "api.example.com"));
}

test "NET-POL-001.I4 legacy policy ls fixture classifies sandbox and global rules" {
    // @test(NET-POL-001.S3#daa9da5f)
    const allocator = std.testing.allocator;
    const json = try readFixture(allocator, "testdata/sbx/json/policy_ls.json");
    defer allocator.free(json);
    const rules = try sandbox.json_parsers.parsePolicyLs(allocator, json);
    defer sandbox.backend.freeItems(sandbox.backend.PolicyRule, allocator, rules);
    try std.testing.expectEqual(@as(usize, 2), rules.len);
    try std.testing.expectEqual(RuleScope.sandbox, classifyScope(&rules[0]));
    try std.testing.expect(isRemovableSandboxNetworkRule(&rules[0], "claude-demo"));
    try std.testing.expect(!isRemovableSandboxNetworkRule(&rules[0], "other"));
    try std.testing.expectEqual(RuleScope.global, classifyScope(&rules[1]));
    try std.testing.expect(!isRemovableSandboxNetworkRule(&rules[1], "claude-demo"));
}

test "NET-POL-001.I4 org/kit/http/filesystem scope rejection and wildcard shadow matching" {
    // @test(NET-POL-001.I4#a3e5e0fb)
    // @test(NET-POL-001.I8#b340ad02)
    const allocator = std.testing.allocator;
    const fixtures = [_]struct {
        scope: []const u8,
        policy_name: ?[]const u8,
        resource_type: []const u8,
        decision: []const u8,
        editable: bool,
        layer: ?[]const u8,
        created_via: ?[]const u8,
        expected_scope: RuleScope,
        removable: bool,
    }{
        .{ .scope = "org", .policy_name = null, .resource_type = "network", .decision = "deny", .editable = true, .layer = "org", .created_via = null, .expected_scope = .org, .removable = false },
        .{ .scope = "sandbox", .policy_name = "kit:foo", .resource_type = "network", .decision = "allow", .editable = true, .layer = "local", .created_via = "added", .expected_scope = .kit, .removable = false },
        .{ .scope = "sandbox:s", .policy_name = null, .resource_type = "network", .decision = "deny", .editable = true, .layer = "local", .created_via = "provisioned", .expected_scope = .kit, .removable = false },
        .{ .scope = "sandbox", .policy_name = null, .resource_type = "filesystem:read", .decision = "allow", .editable = true, .layer = "local", .created_via = "added", .expected_scope = .sandbox, .removable = false },
        .{ .scope = "sandbox", .policy_name = null, .resource_type = "http", .decision = "deny", .editable = true, .layer = "local", .created_via = "added", .expected_scope = .sandbox, .removable = false },
        .{ .scope = "sandbox", .policy_name = null, .resource_type = "network", .decision = "deny", .editable = false, .layer = "local", .created_via = "added", .expected_scope = .sandbox, .removable = false },
        .{ .scope = "sandbox", .policy_name = null, .resource_type = "network", .decision = "deny", .editable = true, .layer = "local", .created_via = "added", .expected_scope = .sandbox, .removable = true },
    };
    for (fixtures) |fx| {
        const scope_text = try allocator.dupe(u8, fx.scope);
        defer allocator.free(scope_text);
        const resource_type = try allocator.dupe(u8, fx.resource_type);
        defer allocator.free(resource_type);
        const decision = try allocator.dupe(u8, fx.decision);
        defer allocator.free(decision);
        const policy_name = if (fx.policy_name) |n| try allocator.dupe(u8, n) else null;
        defer if (policy_name) |n| allocator.free(n);
        const layer = if (fx.layer) |l| try allocator.dupe(u8, l) else null;
        defer if (layer) |l| allocator.free(l);
        var provenance: ?sandbox.backend.PolicyProvenance = null;
        if (fx.created_via) |cv| {
            provenance = .{ .created_via = try allocator.dupe(u8, cv) };
        }
        defer if (provenance) |*p| p.deinit(allocator);
        var rule = sandbox.backend.PolicyRule{
            .policy_name = policy_name,
            .scope = scope_text,
            .resource_type = resource_type,
            .decision = decision,
            .layer = layer,
            .editable = fx.editable,
            .provenance = provenance,
            .resources = &.{},
        };
        const resources = try allocator.alloc([]u8, 1);
        resources[0] = try allocator.dupe(u8, "api.example.com:443");
        rule.resources = resources;
        defer {
            allocator.free(resources[0]);
            allocator.free(resources);
        }
        try std.testing.expectEqual(fx.expected_scope, classifyScope(&rule));
        try std.testing.expectEqual(fx.removable, isRemovableSandboxNetworkRule(&rule, "s"));
    }

    // Shadow matching normalization and wildcards.
    var rules_buf: [3]sandbox.backend.PolicyRule = undefined;
    var deny_res: [1][]u8 = .{@constCast("*.example.com")};
    const global_deny = sandbox.backend.PolicyRule{
        .scope = @constCast("global"),
        .resource_type = @constCast("network"),
        .decision = @constCast("deny"),
        .resources = deny_res[0..],
    };
    var org_res: [1][]u8 = .{@constCast("api.example.com:443")};
    const org_deny = sandbox.backend.PolicyRule{
        .scope = @constCast("org"),
        .resource_type = @constCast("network"),
        .decision = @constCast("deny"),
        .resources = org_res[0..],
    };
    var allow_res: [1][]u8 = .{@constCast("**")};
    const global_allow = sandbox.backend.PolicyRule{
        .scope = @constCast("global"),
        .resource_type = @constCast("network"),
        .decision = @constCast("allow"),
        .resources = allow_res[0..],
    };
    rules_buf[0] = global_deny;
    rules_buf[1] = org_deny;
    rules_buf[2] = global_allow;
    try std.testing.expect(isShadowedByOuterDeny(&rules_buf, "api.example.com:443"));
    try std.testing.expect(isShadowedByOuterDeny(&rules_buf, "api.example.com"));
    try std.testing.expect(isShadowedByOuterDeny(&rules_buf, "sub.example.com:8080"));
    try std.testing.expect(!isShadowedByOuterDeny(&rules_buf, "other.org"));
    try std.testing.expect(!isShadowedByOuterDeny(rules_buf[2..], "api.example.com"));
}

test "NET-POL-001.I3 E1 allowHost/denyHost validate host and authorize before backend" {
    // @test(NET-POL-001.I3#6b8b9d92)
    // @test(NET-POL-001.E1#49fd0345)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    const sx = fake.asBackend();

    try allowHost(allocator, sx, "claude-demo", "api.example.com", .host_user_key);
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
    try std.testing.expectEqualStrings("claude-demo", fake.lastSandbox());
    try std.testing.expectEqualStrings("api.example.com", fake.lastHost());

    try denyHost(allocator, sx, "claude-demo", "ads.example.com", .host_user_key);
    try std.testing.expectEqual(@as(usize, 1), fake.deny_calls);
    try std.testing.expectEqualStrings("ads.example.com", fake.lastHost());

    try std.testing.expectError(error.ExplicitHostUserActionRequired, allowHost(allocator, sx, "claude-demo", "api.example.com", .daemon_event));
    try std.testing.expectError(error.ExplicitHostUserActionRequired, denyHost(allocator, sx, "claude-demo", "api.example.com", .automatic_timer));
    try std.testing.expectError(error.InitialHyphen, allowHost(allocator, sx, "claude-demo", "--all", .host_user_key));
    try std.testing.expectError(error.InvalidHostname, denyHost(allocator, sx, "claude-demo", "a.example.com,b.example.com", .host_user_key));
    try std.testing.expectError(error.Whitespace, allowHost(allocator, sx, "claude-demo", "bad host", .host_user_key));
    try std.testing.expectError(error.ControlCharacter, denyHost(allocator, sx, "claude-demo", "bad\x1bhost", .host_user_key));
    try std.testing.expectError(error.InvalidSandboxName, allowHost(allocator, sx, "bad@sbx", "api.example.com", .host_user_key));
    // Invalid inputs and unauthorized origins never reached the backend.
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 1), fake.deny_calls);
}

test "NET-POL-001.I1 I2 S1 S2 S3 allow/deny and conflict removal retry" {
    // @test(NET-POL-001.I1#3f7471d6)
    // @test(NET-POL-001.I2#25cfe3cc)
    // @test(NET-POL-001.I5#5f8c6eb9)
    // @test(NET-POL-001.S1#b9ae69c5)
    // @test(NET-POL-001.S2#92b4d3dc)
    const allocator = std.testing.allocator;
    const json = try readFixture(allocator, "testdata/sbx/json/policy_ls.json");
    defer allocator.free(json);
    const rules = try sandbox.json_parsers.parsePolicyLs(allocator, json);
    defer sandbox.backend.freeItems(sandbox.backend.PolicyRule, allocator, rules);

    const opposite = try findOppositeSandboxRules(allocator, rules, "claude-demo", "api.example.com:443", .allow);
    defer allocator.free(opposite);
    try std.testing.expectEqual(@as(usize, 1), opposite.len);
    try std.testing.expectEqualStrings("rule-42", opposite[0].id.?);

    const none = try findOppositeSandboxRules(allocator, rules, "claude-demo", "api.example.com", .deny);
    defer allocator.free(none);
    try std.testing.expectEqual(@as(usize, 0), none.len);

    const other_sandbox = try findOppositeSandboxRules(allocator, rules, "other-sbx", "api.example.com", .allow);
    defer allocator.free(other_sandbox);
    try std.testing.expectEqual(@as(usize, 0), other_sandbox.len);

    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .policy_ls_json = json });
    const sx = fake.asBackend();
    try resolveConflictAndRetry(allocator, sx, "claude-demo", "api.example.com", .allow, opposite, .host_user_key);
    try std.testing.expectEqual(@as(usize, 1), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 0), fake.deny_calls);
    try std.testing.expectEqualStrings("claude-demo", fake.lastSandbox());
    try std.testing.expectEqualStrings("api.example.com", fake.lastHost());
    try std.testing.expect(fake.policy_list_calls >= 1);

    try std.testing.expectError(error.ExplicitHostUserActionRequired, resolveConflictAndRetry(allocator, sx, "claude-demo", "api.example.com", .allow, opposite, .daemon_event));
    try std.testing.expectEqual(@as(usize, 1), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
}

test "NET-POL-001.I5 resolveConflictAndRetry requires validation of every rule id" {
    // @test(NET-POL-001.I5#5f8c6eb9)
    // @test(NET-POL-001.I3#6b8b9d92)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    const sx = fake.asBackend();
    var bad_rule = sandbox.backend.PolicyRule{
        .scope = @constCast("sandbox"),
        .applies_to = @constCast("claude-demo"),
        .resource_type = @constCast("network"),
        .decision = @constCast("deny"),
        .editable = true,
        .resources = &.{},
    };
    var bad_id: []u8 = @constCast("--bad");
    bad_rule.id = bad_id;
    const ptrs = [_]*const sandbox.backend.PolicyRule{&bad_rule};
    try std.testing.expectError(
        error.InitialHyphen,
        resolveConflictAndRetry(allocator, sx, "claude-demo", "api.example.com", .allow, &ptrs, .host_user_key),
    );
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls);
    bad_id = @constCast("rule-ok");
}

test "NET-POL-001.I8 removeRule refuses non-removable inline and removes removable by id" {
    // @test(NET-POL-001.I8#b340ad02)
    // @test(NET-POL-001.I5#5f8c6eb9)
    const allocator = std.testing.allocator;
    const json = try readFixture(allocator, "testdata/sbx/json/real_v054_policy_ls.json");
    defer allocator.free(json);
    const rules = try sandbox.json_parsers.parsePolicyLs(allocator, json);
    defer sandbox.backend.freeItems(sandbox.backend.PolicyRule, allocator, rules);

    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .policy_ls_json = json });
    const sx = fake.asBackend();

    var kit_rule: *const sandbox.backend.PolicyRule = &rules[0];
    var fs_rule: *const sandbox.backend.PolicyRule = &rules[0];
    var added_rule: *const sandbox.backend.PolicyRule = &rules[0];
    var global_deny: *const sandbox.backend.PolicyRule = &rules[0];
    for (rules) |*rule| {
        if (rule.provenance) |prov| {
            if (prov.created_via) |via| {
                if (std.mem.eql(u8, via, "provisioned")) kit_rule = rule;
            }
        }
        if (std.mem.eql(u8, rule.resource_type, "filesystem:read")) fs_rule = rule;
        if (rule.editable and std.mem.eql(u8, rule.resource_type, "network")) added_rule = rule;
        if (std.mem.eql(u8, rule.decision, "deny") and std.mem.eql(u8, rule.resource_type, "network")) global_deny = rule;
    }
    try std.testing.expectError(error.NonRemovableRule, removeRule(allocator, sx, "opencode-perithek", kit_rule, .host_user_key));
    try std.testing.expectError(error.NonRemovableRule, removeRule(allocator, sx, "opencode-perithek", fs_rule, .host_user_key));
    try std.testing.expectError(error.NonRemovableRule, removeRule(allocator, sx, "opencode-perithek", global_deny, .host_user_key));
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);

    try removeRule(allocator, sx, "opencode-perithek", added_rule, .host_user_key);
    try std.testing.expectEqual(@as(usize, 1), fake.rule_removals);
    try std.testing.expectError(error.ExplicitHostUserActionRequired, removeRule(allocator, sx, "opencode-perithek", added_rule, .daemon_event));
    try std.testing.expectEqual(@as(usize, 1), fake.rule_removals);
}

test "NET-POL-001.I6 zero automatic grants property over origins and adversarial hosts" {
    // @test(NET-POL-001.I6#0650faca)
    // @test(NET-POL-001.I3#6b8b9d92)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
            const sx = fake.asBackend();
            const origins = [_]security.authz.Origin{ .host_user_key, .daemon_event, .agent_pty_output, .automatic_timer };
            const origin = origins[rng.uintLessThan(usize, origins.len)];
            const advertise = rng.boolean();
            const sample = if (advertise)
                try testutil.randomAdversarialString(allocator, rng, 4)
            else
                try allocator.dupe(u8, "valid.example.com");
            defer allocator.free(sample);
            const allow_ok = if (allowHost(allocator, sx, "claude-demo", sample, origin)) |_| true else |_| false;
            const deny_ok = if (denyHost(allocator, sx, "claude-demo", sample, origin)) |_| true else |_| false;
            if (origin != .host_user_key) {
                try std.testing.expect(!allow_ok and !deny_ok);
                try std.testing.expectEqual(@as(usize, 0), fake.allow_calls + fake.deny_calls);
            } else {
                const valid = if (security.input.validateHostname(sample)) |_| true else |_| false;
                try std.testing.expectEqual(valid, allow_ok);
                try std.testing.expectEqual(valid, deny_ok);
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

const SelectorRecord = struct {
    is_id: bool = true,
    buf: [128]u8 = @splat(0),
    len: usize = 0,
};

const SelectorBackend = struct {
    removed: [8]SelectorRecord = @splat(SelectorRecord{}),
    removed_count: usize = 0,
    allow_calls: usize = 0,
    deny_calls: usize = 0,
    policy_list_calls: usize = 0,
    conflict_allow: bool = false,
    last_host_buf: [128]u8 = @splat(0),
    last_host_len: usize = 0,

    fn asBackend(self: *SelectorBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn copyHost(self: *SelectorBackend, value: []const u8) void {
        const n = @min(value.len, self.last_host_buf.len);
        @memcpy(self.last_host_buf[0..n], value[0..n]);
        self.last_host_len = n;
    }

    fn listSandboxes(_: *anyopaque, _: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.SandboxInfo) {
        return .{ .ok = &.{} };
    }
    fn loadNetworkLog(_: *anyopaque, _: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.NetworkLogEntry) {
        return .{ .ok = &.{} };
    }
    fn listPolicies(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.PolicyRule) {
        const self: *SelectorBackend = @ptrCast(@alignCast(ctx));
        self.policy_list_calls += 1;
        return .{ .ok = &.{} };
    }
    fn listApprovals(_: *anyopaque, _: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.ApprovalRequest) {
        return .{ .ok = &.{} };
    }
    fn respondApproval(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn listSecrets(_: *anyopaque, _: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.SecretEntry) {
        return .{ .ok = &.{} };
    }
    fn setSecret(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: sandbox.backend.SetSecretOptions, _: ?*security.secret_buf.DefaultSecretBuffer) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn removeSecret(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn allowNetwork(ctx: *anyopaque, allocator: std.mem.Allocator, _: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        const self: *SelectorBackend = @ptrCast(@alignCast(ctx));
        self.allow_calls += 1;
        self.copyHost(host);
        if (self.conflict_allow) {
            const stderr = allocator.dupe(u8, "\x1b]2;hijack\x07 conflict: opposite rule exists") catch return .{ .err = .{ .kind = .io_failed } };
            return .{ .err = .{ .kind = .non_zero_exit, .stderr = stderr } };
        }
        return .{ .ok = {} };
    }
    fn denyNetwork(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        const self: *SelectorBackend = @ptrCast(@alignCast(ctx));
        self.deny_calls += 1;
        self.copyHost(host);
        return .{ .ok = {} };
    }
    fn removeNetworkRule(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8, selector: sandbox.backend.RemoveRuleSelector) sandbox.backend.Outcome(void) {
        const self: *SelectorBackend = @ptrCast(@alignCast(ctx));
        if (self.removed_count >= self.removed.len) return .{ .err = .{ .kind = .io_failed } };
        const rec = &self.removed[self.removed_count];
        self.removed_count += 1;
        const text = switch (selector) {
            .id => |id| blk: {
                rec.is_id = true;
                break :blk id;
            },
            .resource => |resource| blk: {
                rec.is_id = false;
                break :blk resource;
            },
        };
        const n = @min(text.len, rec.buf.len);
        @memcpy(rec.buf[0..n], text[0..n]);
        rec.len = n;
        return .{ .ok = {} };
    }
    fn removeEnvironment(_: *anyopaque, _: std.mem.Allocator, _: []const []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn runEnvironment(_: *anyopaque, _: std.mem.Allocator, _: []const []const u8, _: []const []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn execEnvironment(_: *anyopaque, _: std.mem.Allocator, _: []const []const u8, _: []const []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn streamEvents(_: *anyopaque, _: std.mem.Allocator, _: sandbox.backend.EventCallback) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }

    const vtable = sandbox.backend.SbxBackend.VTable{
        .listSandboxes = listSandboxes,
        .loadNetworkLog = loadNetworkLog,
        .listPolicies = listPolicies,
        .listApprovals = listApprovals,
        .respondApproval = respondApproval,
        .listSecrets = listSecrets,
        .setSecret = setSecret,
        .removeSecret = removeSecret,
        .allowNetwork = allowNetwork,
        .denyNetwork = denyNetwork,
        .removeNetworkRule = removeNetworkRule,
        .removeEnvironment = removeEnvironment,
        .runEnvironment = runEnvironment,
        .execEnvironment = execEnvironment,
        .streamEvents = streamEvents,
    };
};

test "NET-POL-001.I5 removes every opposite rule id then retries and refreshes" {
    // @test(NET-POL-001.I5#5f8c6eb9)
    // @test(NET-POL-001.S3#daa9da5f)
    const allocator = std.testing.allocator;
    var backend = SelectorBackend{};
    var rule_a = sandbox.backend.PolicyRule{
        .scope = @constCast("sandbox:claude-demo"),
        .applies_to = @constCast("sandbox:claude-demo"),
        .resource_type = @constCast("network"),
        .decision = @constCast("deny"),
        .editable = true,
        .resources = &.{},
    };
    rule_a.id = @constCast("rule-42");
    var rule_b = rule_a;
    rule_b.id = @constCast("rule-77");
    const rules = [_]*const sandbox.backend.PolicyRule{ &rule_a, &rule_b };
    try resolveConflictAndRetry(allocator, backend.asBackend(), "claude-demo", "api.example.com", .allow, &rules, .host_user_key);
    try std.testing.expectEqual(@as(usize, 2), backend.removed_count);
    try std.testing.expectEqual(@as(usize, 1), backend.allow_calls);
    try std.testing.expectEqual(@as(usize, 0), backend.deny_calls);
    try std.testing.expectEqual(@as(usize, 1), backend.policy_list_calls);
    try std.testing.expect(backend.removed[0].is_id);
    try std.testing.expect(backend.removed[1].is_id);
    try std.testing.expectEqualStrings("rule-42", backend.removed[0].buf[0..backend.removed[0].len]);
    try std.testing.expectEqualStrings("rule-77", backend.removed[1].buf[0..backend.removed[1].len]);
    try std.testing.expectEqualStrings("api.example.com", backend.last_host_buf[0..backend.last_host_len]);
}

test "NET-POL-001.I5 validates every opposite rule id before any removal" {
    // @test(NET-POL-001.I5#5f8c6eb9)
    // @test(NET-POL-001.I3#6b8b9d92)
    const allocator = std.testing.allocator;
    var backend = SelectorBackend{};
    var good_rule = sandbox.backend.PolicyRule{
        .scope = @constCast("sandbox:claude-demo"),
        .applies_to = @constCast("sandbox:claude-demo"),
        .resource_type = @constCast("network"),
        .decision = @constCast("deny"),
        .editable = true,
        .resources = &.{},
    };
    good_rule.id = @constCast("rule-1");
    var bad_rule = good_rule;
    bad_rule.id = @constCast("--bad");
    const rules = [_]*const sandbox.backend.PolicyRule{ &good_rule, &bad_rule };
    try std.testing.expectError(
        error.InitialHyphen,
        resolveConflictAndRetry(allocator, backend.asBackend(), "claude-demo", "api.example.com", .allow, &rules, .host_user_key),
    );
    try std.testing.expectEqual(@as(usize, 0), backend.removed_count);
    try std.testing.expectEqual(@as(usize, 0), backend.allow_calls);
}

test "NET-POL-001.I5 falls back to resource selector when opposite rule has no id" {
    // @test(NET-POL-001.I5#5f8c6eb9)
    const allocator = std.testing.allocator;
    var backend = SelectorBackend{};
    var rule = sandbox.backend.PolicyRule{
        .scope = @constCast("sandbox:claude-demo"),
        .applies_to = @constCast("sandbox:claude-demo"),
        .resource_type = @constCast("network"),
        .decision = @constCast("allow"),
        .editable = true,
        .resources = &.{},
    };
    rule.id = null;
    const rules = [_]*const sandbox.backend.PolicyRule{&rule};
    try resolveConflictAndRetry(allocator, backend.asBackend(), "claude-demo", "api.example.com", .deny, &rules, .host_user_key);
    try std.testing.expectEqual(@as(usize, 1), backend.removed_count);
    try std.testing.expect(!backend.removed[0].is_id);
    try std.testing.expectEqualStrings("api.example.com", backend.removed[0].buf[0..backend.removed[0].len]);
    try std.testing.expectEqual(@as(usize, 1), backend.deny_calls);
    try std.testing.expectEqual(@as(usize, 0), backend.allow_calls);
}

test "NET-POL-001.I8 removeRule validates rule id before backend call" {
    // @test(NET-POL-001.I8#b340ad02)
    const allocator = std.testing.allocator;
    var backend = SelectorBackend{};
    var rule = sandbox.backend.PolicyRule{
        .scope = @constCast("sandbox:claude-demo"),
        .applies_to = @constCast("sandbox:claude-demo"),
        .resource_type = @constCast("network"),
        .decision = @constCast("deny"),
        .editable = true,
        .resources = &.{},
    };
    rule.id = @constCast("--bad");
    try std.testing.expectError(
        error.InitialHyphen,
        removeRule(allocator, backend.asBackend(), "claude-demo", &rule, .host_user_key),
    );
    try std.testing.expectEqual(@as(usize, 0), backend.removed_count);
}

test "NET-POL-001.E2 conflict backend error maps to Conflict with sanitized message capture" {
    // @test(NET-POL-001.E2#7acc63a5)
    // @test(NET-POL-001.I1#3f7471d6)
    const allocator = std.testing.allocator;
    var backend = SelectorBackend{ .conflict_allow = true };
    var message: ?[]u8 = null;
    defer if (message) |text| allocator.free(text);
    try std.testing.expectError(
        error.Conflict,
        allowHostWithMessage(allocator, backend.asBackend(), "claude-demo", "api.example.com", .host_user_key, &message),
    );
    try std.testing.expect(message != null);
    try std.testing.expect(std.mem.indexOf(u8, message.?, "conflict") != null);
    try std.testing.expect(std.mem.indexOf(u8, message.?, "hijack") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, message.?, 0x1b) == null);
}

test "NET-POL-001.I5 findOppositeSandboxRules OOM safe" {
    // @test(NET-POL-001.I5#5f8c6eb9)
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            const resources = [_][]u8{@constCast("api.example.com")};
            const rules = [_]sandbox.backend.PolicyRule{.{
                .id = @constCast("rule-42"),
                .scope = @constCast("sandbox:claude-demo"),
                .applies_to = @constCast("sandbox:claude-demo"),
                .resource_type = @constCast("network"),
                .decision = @constCast("deny"),
                .editable = true,
                .resources = @constCast(resources[0..]),
            }};
            const found = try findOppositeSandboxRules(allocator, rules[0..], "claude-demo", "api.example.com", .allow);
            defer allocator.free(found);
            try std.testing.expectEqual(@as(usize, 1), found.len);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}
