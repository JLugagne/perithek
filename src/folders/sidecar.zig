const std = @import("std");
const builtin = @import("builtin");
const security = @import("security");
const sandbox = @import("sandbox");
const yaml_codec = @import("yaml_codec.zig");

const max_sidecar_bytes: usize = 1024 * 1024;
var temp_counter: std.atomic.Value(u64) = .init(0);

/// Fault-injection point for atomic sidecar and sbxenv writes (`FLD-STR-001.E1`).
pub const Fault = enum {
    none,
    temp_create,
    write,
    fsync,
    rename,
};

/// Test hooks for simulating host filesystem write failures.
pub const Hooks = struct {
    fault: Fault = .none,
};

/// Explicit domain error set for `.perithek.yaml` sidecar parsing, merging,
/// policy synchronization, imports, and atomic persistence.
pub const Error = error{
    OutOfMemory,
    MalformedYaml,
    InvalidSchema,
    UnknownKey,
    InvalidTemplate,
    InvalidHost,
    InvalidSandbox,
    DuplicateHost,
    Conflict,
    ReadFailed,
    WriteFailed,
    FsyncFailed,
    RenameFailed,
    BackendFailed,
};

/// Decision for a declarative host policy rule.
pub const Decision = enum { allow, deny };

const default_scalar_tag = "tag:yaml.org,2002:str";
const default_sequence_tag = "tag:yaml.org,2002:seq";
const default_mapping_tag = "tag:yaml.org,2002:map";

/// Owned declarative allow/deny host lists (`FLD-POL-001`).
pub const Policies = struct {
    allow: [][]u8 = &.{},
    deny: [][]u8 = &.{},

    /// Frees every owned host string and both lists.
    pub fn deinit(self: *Policies, allocator: std.mem.Allocator) void {
        for (self.allow) |host| allocator.free(host);
        if (self.allow.len > 0) allocator.free(self.allow);
        for (self.deny) |host| allocator.free(host);
        if (self.deny.len > 0) allocator.free(self.deny);
        self.* = .{};
    }

    pub fn isEmpty(self: *const Policies) bool {
        return self.allow.len == 0 and self.deny.len == 0;
    }

    pub fn total(self: *const Policies) usize {
        return self.allow.len + self.deny.len;
    }

    /// Validates and adds one host rule, rejecting duplicates and conflicts.
    /// @implements(FLD-POL-001.I2#0b6003a1)
    pub fn addRule(self: *Policies, allocator: std.mem.Allocator, decision: Decision, host: []const u8) Error!void {
        security.input.validateHostname(host) catch return error.InvalidHost;
        for (self.allow) |existing| {
            if (std.ascii.eqlIgnoreCase(existing, host)) {
                if (decision == .allow) return error.DuplicateHost;
                return error.Conflict;
            }
        }
        for (self.deny) |existing| {
            if (std.ascii.eqlIgnoreCase(existing, host)) {
                if (decision == .deny) return error.DuplicateHost;
                return error.Conflict;
            }
        }
        const copy = allocator.dupe(u8, host) catch return error.OutOfMemory;
        errdefer allocator.free(copy);
        const target = if (decision == .allow) &self.allow else &self.deny;
        const old_len = target.*.len;
        const grown = allocator.alloc([]u8, old_len + 1) catch return error.OutOfMemory;
        @memcpy(grown[0..old_len], target.*[0..old_len]);
        grown[old_len] = copy;
        if (old_len > 0) allocator.free(target.*);
        target.* = grown;
    }
};

fn validatePoliciesStrict(policies: *const Policies) Error!void {
    for (policies.allow, 0..) |host, i| {
        security.input.validateHostname(host) catch return error.InvalidHost;
        for (policies.deny) |other| {
            if (std.ascii.eqlIgnoreCase(other, host)) return error.Conflict;
        }
        var j: usize = i + 1;
        while (j < policies.allow.len) : (j += 1) {
            if (std.ascii.eqlIgnoreCase(policies.allow[j], host)) return error.DuplicateHost;
        }
    }
    for (policies.deny, 0..) |host, i| {
        security.input.validateHostname(host) catch return error.InvalidHost;
        var j: usize = i + 1;
        while (j < policies.deny.len) : (j += 1) {
            if (std.ascii.eqlIgnoreCase(policies.deny[j], host)) return error.DuplicateHost;
        }
    }
}

fn clonePolicies(allocator: std.mem.Allocator, src: *const Policies) Error!Policies {
    var out = Policies{};
    errdefer out.deinit(allocator);
    for (src.allow) |host| try out.addRule(allocator, .allow, host);
    for (src.deny) |host| try out.addRule(allocator, .deny, host);
    return out;
}

/// Owned parsed `.perithek.yaml` sidecar document.
/// @implements(FLD-POL-001#fac02430)
pub const Sidecar = struct {
    template: ?[]u8 = null,
    policies: Policies = .{},

    pub fn initEmpty() Sidecar {
        return .{};
    }

    pub fn deinit(self: *Sidecar, allocator: std.mem.Allocator) void {
        if (self.template) |t| allocator.free(t);
        self.policies.deinit(allocator);
        self.* = .{};
    }

    pub fn isActive(self: *const Sidecar) bool {
        return (self.template != null and self.template.?.len > 0) or !self.policies.isEmpty();
    }

    /// Parses a strict sidecar document: only schemaVersion "1", optional
    /// template, and optional policies.{allow,deny} keys are accepted.
    /// @implements(FLD-POL-001.I1#0f8a46d9)
    /// @implements(FLD-POL-001.E1#96b7df21)
    pub fn parse(allocator: std.mem.Allocator, text: []const u8) Error!Sidecar {
        var doc = yaml_codec.Document.parse(allocator, text) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidTemplateHeader => return error.InvalidTemplate,
            else => return error.MalformedYaml,
        };
        defer doc.deinit(allocator);
        const root_map = switch (doc.root) {
            .mapping => |*m| m,
            else => return error.InvalidSchema,
        };
        var sidecar = Sidecar{};
        errdefer sidecar.deinit(allocator);
        var saw_schema = false;
        for (root_map.pairs.items) |*pair| {
            const key = switch (pair.key) {
                .scalar => |s| s.text,
                else => return error.InvalidSchema,
            };
            if (std.mem.eql(u8, key, "schemaVersion")) {
                const version = switch (pair.value) {
                    .scalar => |s| s.text,
                    else => return error.InvalidSchema,
                };
                if (!std.mem.eql(u8, version, "1")) return error.InvalidSchema;
                saw_schema = true;
            } else if (std.mem.eql(u8, key, "template")) {
                const text_value = switch (pair.value) {
                    .scalar => |s| s.text,
                    else => return error.InvalidTemplate,
                };
                yaml_codec.validateTemplateFilename(text_value) catch return error.InvalidTemplate;
                if (sidecar.template != null) return error.InvalidTemplate;
                sidecar.template = allocator.dupe(u8, text_value) catch return error.OutOfMemory;
            } else if (std.mem.eql(u8, key, "policies")) {
                const policies_map = switch (pair.value) {
                    .mapping => |*m| m,
                    else => return error.InvalidSchema,
                };
                for (policies_map.pairs.items) |*policy_pair| {
                    const policy_key = switch (policy_pair.key) {
                        .scalar => |s| s.text,
                        else => return error.UnknownKey,
                    };
                    const decision: Decision = if (std.mem.eql(u8, policy_key, "allow"))
                        .allow
                    else if (std.mem.eql(u8, policy_key, "deny"))
                        .deny
                    else
                        return error.UnknownKey;
                    const seq = switch (policy_pair.value) {
                        .sequence => |*s| s,
                        else => return error.InvalidHost,
                    };
                    for (seq.items.items) |*item| {
                        const host = switch (item.*) {
                            .scalar => |s| s.text,
                            else => return error.InvalidHost,
                        };
                        try sidecar.policies.addRule(allocator, decision, host);
                    }
                }
            } else {
                return error.UnknownKey;
            }
        }
        if (!saw_schema) return error.InvalidSchema;
        return sidecar;
    }

    /// Serializes this sidecar with a strict minimal schema.
    /// @implements(FLD-POL-001.I1#0f8a46d9)
    pub fn serialize(self: *const Sidecar, allocator: std.mem.Allocator) Error![]u8 {
        try validatePoliciesStrict(&self.policies);
        if (self.template) |tpl| {
            yaml_codec.validateTemplateFilename(tpl) catch return error.InvalidTemplate;
        }
        var root = try newMapping(allocator);
        defer root.deinit(allocator);

        try mapSetOwned(allocator, &root, "schemaVersion", try newQuotedScalar(allocator, "1"));
        if (self.template) |tpl| {
            try mapSetOwned(allocator, &root, "template", try newQuotedScalar(allocator, tpl));
        }
        if (!self.policies.isEmpty()) {
            var policies_map = try newMapping(allocator);
            var policies_owned = true;
            defer if (policies_owned) policies_map.deinit(allocator);
            if (self.policies.allow.len > 0) {
                var allow_seq = try newSequence(allocator);
                var allow_owned = true;
                defer if (allow_owned) allow_seq.deinit(allocator);
                for (self.policies.allow) |host| {
                    var scalar = try newQuotedScalar(allocator, host);
                    allow_seq.sequence.items.append(allocator, scalar) catch {
                        scalar.deinit(allocator);
                        return error.OutOfMemory;
                    };
                }
                allow_owned = false;
                try mapSetOwned(allocator, &policies_map, "allow", allow_seq);
            }
            if (self.policies.deny.len > 0) {
                var deny_seq = try newSequence(allocator);
                var deny_owned = true;
                defer if (deny_owned) deny_seq.deinit(allocator);
                for (self.policies.deny) |host| {
                    var scalar = try newQuotedScalar(allocator, host);
                    deny_seq.sequence.items.append(allocator, scalar) catch {
                        scalar.deinit(allocator);
                        return error.OutOfMemory;
                    };
                }
                deny_owned = false;
                try mapSetOwned(allocator, &policies_map, "deny", deny_seq);
            }
            policies_owned = false;
            try mapSetOwned(allocator, &root, "policies", policies_map);
        }
        return yaml_codec.serializeValue(allocator, &root) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.WriteFailed,
        };
    }

    pub fn setTemplate(self: *Sidecar, allocator: std.mem.Allocator, filename: []const u8) Error!void {
        yaml_codec.validateTemplateFilename(filename) catch return error.InvalidTemplate;
        const copy = allocator.dupe(u8, filename) catch return error.OutOfMemory;
        if (self.template) |old| allocator.free(old);
        self.template = copy;
    }

    pub fn clearTemplate(self: *Sidecar, allocator: std.mem.Allocator) void {
        if (self.template) |t| allocator.free(t);
        self.template = null;
    }

    pub fn addRule(self: *Sidecar, allocator: std.mem.Allocator, decision: Decision, host: []const u8) Error!void {
        return self.policies.addRule(allocator, decision, host);
    }
};

fn newMapping(allocator: std.mem.Allocator) Error!yaml_codec.Value {
    const tag = allocator.dupeSentinel(u8, default_mapping_tag, 0) catch return error.OutOfMemory;
    return .{ .mapping = .{ .tag = tag } };
}

fn newSequence(allocator: std.mem.Allocator) Error!yaml_codec.Value {
    const tag = allocator.dupeSentinel(u8, default_sequence_tag, 0) catch return error.OutOfMemory;
    return .{ .sequence = .{ .tag = tag } };
}

fn newQuotedScalar(allocator: std.mem.Allocator, text: []const u8) Error!yaml_codec.Value {
    const copy = allocator.dupe(u8, text) catch return error.OutOfMemory;
    errdefer allocator.free(copy);
    const tag = allocator.dupeSentinel(u8, default_scalar_tag, 0) catch return error.OutOfMemory;
    return .{ .scalar = .{ .text = copy, .tag = tag, .style = .double_quoted } };
}

fn mapGetConst(map: *const yaml_codec.Mapping, key: []const u8) ?*const yaml_codec.Value {
    for (map.pairs.items) |*pair| {
        switch (pair.key) {
            .scalar => |s| if (std.mem.eql(u8, s.text, key)) return &pair.value,
            else => {},
        }
    }
    return null;
}

fn newPlainScalar(allocator: std.mem.Allocator, text: []const u8) Error!yaml_codec.Value {
    const copy = allocator.dupe(u8, text) catch return error.OutOfMemory;
    errdefer allocator.free(copy);
    const tag = allocator.dupeSentinel(u8, default_scalar_tag, 0) catch return error.OutOfMemory;
    return .{ .scalar = .{ .text = copy, .tag = tag, .style = .plain } };
}

fn mapSetOwned(allocator: std.mem.Allocator, map_value: *yaml_codec.Value, key: []const u8, value: yaml_codec.Value) Error!void {
    const map = &map_value.mapping;
    var owned = value;
    errdefer owned.deinit(allocator);
    for (map.pairs.items) |*pair| {
        switch (pair.key) {
            .scalar => |s| if (std.mem.eql(u8, s.text, key)) {
                pair.value.deinit(allocator);
                pair.value = owned;
                return;
            },
            else => {},
        }
    }
    var key_value = try newPlainScalar(allocator, key);
    errdefer key_value.deinit(allocator);
    map.pairs.append(allocator, .{ .key = key_value, .value = owned }) catch return error.OutOfMemory;
}

/// Returns `"<dirname(sbxenv_path)>/.perithek.yaml"` (default `./.perithek.yaml`).
/// @implements(FLD-POL-001.I1#0f8a46d9)
pub fn sidecarPath(allocator: std.mem.Allocator, sbxenv_path: []const u8) Error![]u8 {
    if (sbxenv_path.len == 0) return error.WriteFailed;
    const dirname = std.fs.path.dirname(sbxenv_path);
    if (dirname == null or dirname.?.len == 0 or std.mem.eql(u8, dirname.?, ".")) {
        return allocator.dupe(u8, "./.perithek.yaml") catch return error.OutOfMemory;
    }
    const base = dirname.?;
    if (base[base.len - 1] == '/') {
        return std.fmt.allocPrint(allocator, "{s}.perithek.yaml", .{base}) catch return error.OutOfMemory;
    }
    return std.fmt.allocPrint(allocator, "{s}/.perithek.yaml", .{base}) catch return error.OutOfMemory;
}

fn readAtImpl(io: std.Io, allocator: std.mem.Allocator, path: []const u8) Error!?Sidecar {
    if (path.len == 0) return error.ReadFailed;
    const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(max_sidecar_bytes)) catch |err| switch (err) {
        error.FileNotFound => return null,
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ReadFailed,
    };
    defer allocator.free(bytes);
    const parsed = try Sidecar.parse(allocator, bytes);
    return parsed;
}

pub fn readAt(io: std.Io, allocator: std.mem.Allocator, path: []const u8) Error!?Sidecar {
    return readAtImpl(io, allocator, path);
}

pub fn readLocal(io: std.Io, allocator: std.mem.Allocator, sbxenv_path: []const u8) Error!?Sidecar {
    const path = try sidecarPath(allocator, sbxenv_path);
    defer allocator.free(path);
    return readAtImpl(io, allocator, path);
}

pub fn saveAt(io: std.Io, allocator: std.mem.Allocator, path: []const u8, sidecar: *const Sidecar, hooks: Hooks) Error!void {
    if (path.len == 0) return error.WriteFailed;
    if (!sidecar.isActive()) {
        std.Io.Dir.cwd().deleteFile(io, path) catch |err| switch (err) {
            error.FileNotFound => {},
            else => return error.WriteFailed,
        };
        return;
    }
    const bytes = try sidecar.serialize(allocator);
    defer allocator.free(bytes);
    return atomicWrite(io, allocator, path, bytes, hooks);
}

pub fn saveLocal(io: std.Io, allocator: std.mem.Allocator, sbxenv_path: []const u8, sidecar: *const Sidecar, hooks: Hooks) Error!void {
    const path = try sidecarPath(allocator, sbxenv_path);
    defer allocator.free(path);
    return saveAt(io, allocator, path, sidecar, hooks);
}

/// Resolves the linked template from `.perithek.yaml` first, falling back to a
/// legacy `# perithek-template:` header from `sbxenv.yaml`.
/// @implements(FLD-POL-001.I3#74a2488c)
/// @implements(FLD-STR-001.I5#a175150d)
pub fn resolveTemplateFilename(allocator: std.mem.Allocator, io: std.Io, sbxenv_path: []const u8, legacy_template: ?[]const u8) Error!?[]u8 {
    var local_opt = try readLocal(io, allocator, sbxenv_path);
    defer if (local_opt) |*local| local.deinit(allocator);
    if (local_opt) |local| {
        if (local.template) |tpl| {
            yaml_codec.validateTemplateFilename(tpl) catch return error.InvalidTemplate;
            return allocator.dupe(u8, tpl) catch return error.OutOfMemory;
        }
    }
    if (legacy_template) |legacy| {
        yaml_codec.validateTemplateFilename(legacy) catch return error.InvalidTemplate;
        return allocator.dupe(u8, legacy) catch return error.OutOfMemory;
    }
    return null;
}

fn templateStem(template_filename: []const u8) Error![]const u8 {
    const stem = if (std.mem.endsWith(u8, template_filename, ".yaml"))
        template_filename[0 .. template_filename.len - 5]
    else if (std.mem.endsWith(u8, template_filename, ".yml"))
        template_filename[0 .. template_filename.len - 4]
    else
        template_filename;
    if (stem.len == 0) return error.InvalidTemplate;
    return stem;
}

fn joinTemplatesSibling(allocator: std.mem.Allocator, templates_dir: []const u8, stem: []const u8) Error![]u8 {
    const trimmed = std.mem.trimEnd(u8, templates_dir, "/");
    if (trimmed.len == 0) {
        return std.fmt.allocPrint(allocator, "/{s}.perithek.yaml", .{stem}) catch return error.OutOfMemory;
    }
    return std.fmt.allocPrint(allocator, "{s}/{s}.perithek.yaml", .{ trimmed, stem }) catch return error.OutOfMemory;
}

/// Merges inherited template policies first and local policies second; a local
/// rule overrides the inherited decision on the same normalized host.
/// @implements(FLD-POL-001.I3#74a2488c)
pub fn mergePolicies(allocator: std.mem.Allocator, inherited: *const Policies, local: *const Policies) Error!Policies {
    try validatePoliciesStrict(inherited);
    try validatePoliciesStrict(local);
    var out = Policies{};
    errdefer out.deinit(allocator);
    for (inherited.allow) |host| {
        if (localHasHost(local, host)) continue;
        try out.addRule(allocator, .allow, host);
    }
    for (inherited.deny) |host| {
        if (localHasHost(local, host)) continue;
        try out.addRule(allocator, .deny, host);
    }
    for (local.allow) |host| try out.addRule(allocator, .allow, host);
    for (local.deny) |host| try out.addRule(allocator, .deny, host);
    return out;
}

fn localHasHost(policies: *const Policies, host: []const u8) bool {
    for (policies.allow) |existing| {
        if (std.ascii.eqlIgnoreCase(existing, host)) return true;
    }
    for (policies.deny) |existing| {
        if (std.ascii.eqlIgnoreCase(existing, host)) return true;
    }
    return false;
}

pub fn loadEffectivePolicies(
    allocator: std.mem.Allocator,
    io: std.Io,
    sbxenv_path: []const u8,
    templates_dir: ?[]const u8,
    legacy_template: ?[]const u8,
) Error!Policies {
    var local_opt = try readLocal(io, allocator, sbxenv_path);
    defer if (local_opt) |*local| local.deinit(allocator);
    const local_policies: *const Policies = if (local_opt) |*local| &local.policies else &(Policies{});

    const effective_template: ?[]const u8 = blk: {
        if (local_opt) |local| {
            if (local.template) |tpl| break :blk tpl;
        }
        if (legacy_template) |legacy| {
            yaml_codec.validateTemplateFilename(legacy) catch return error.InvalidTemplate;
            break :blk legacy;
        }
        break :blk null;
    };

    if (effective_template) |tpl| {
        if (templates_dir) |dir_path| {
            if (dir_path.len > 0) {
                const sibling = try joinTemplatesSibling(allocator, dir_path, try templateStem(tpl));
                defer allocator.free(sibling);
                var inherited_opt = try readAtImpl(io, allocator, sibling);
                defer if (inherited_opt) |*inherited| inherited.deinit(allocator);
                if (inherited_opt) |inherited| {
                    return mergePolicies(allocator, &inherited.policies, local_policies);
                }
            }
        }
    }
    return clonePolicies(allocator, local_policies);
}

pub const SyncResult = struct {
    applied: usize = 0,
    skipped: usize = 0,
    failed: usize = 0,
};

fn validateSyncInputs(sandbox_name: []const u8, policies: *const Policies) Error!void {
    security.input.validateSandboxName(sandbox_name) catch return error.InvalidSandbox;
    try validatePoliciesStrict(policies);
}

fn scopeTokenMatches(value: []const u8, token: []const u8) bool {
    if (std.mem.eql(u8, value, token)) return true;
    return value.len > token.len and std.mem.startsWith(u8, value, token) and value[token.len] == ':';
}

fn ruleIsSandboxScopedNetwork(rule: *const sandbox.backend.PolicyRule, sandbox_name: []const u8) bool {
    if (!std.ascii.eqlIgnoreCase(rule.resource_type, "network")) return false;
    if (rule.status) |status| {
        if (!std.ascii.eqlIgnoreCase(status, "active")) return false;
    }
    if (rule.provenance) |prov| {
        if (prov.created_via) |via| {
            if (std.ascii.eqlIgnoreCase(via, "provisioned")) return false;
        }
    }
    if (rule.layer) |layer| {
        if (scopeTokenMatches(layer, "kit") or scopeTokenMatches(layer, "org") or scopeTokenMatches(layer, "global")) return false;
    }
    if (rule.policy_name) |name| {
        if (std.mem.startsWith(u8, name, "kit:") or std.mem.startsWith(u8, name, "org:")) return false;
    }
    if (rule.id) |id| {
        if (std.mem.startsWith(u8, id, "kit:") or std.mem.startsWith(u8, id, "org:")) return false;
    }
    const scope = rule.scope orelse return false;
    if (scopeTokenMatches(scope, "global") or scopeTokenMatches(scope, "org") or scopeTokenMatches(scope, "kit")) return false;
    if (std.mem.startsWith(u8, scope, "sandbox:")) {
        return std.mem.eql(u8, scope["sandbox:".len..], sandbox_name);
    }
    if (!std.mem.eql(u8, scope, "sandbox")) return false;
    var specified = false;
    if (rule.applies_to) |applies| {
        if (applies.len > 0 and !std.mem.eql(u8, applies, "*") and !std.mem.eql(u8, applies, "all")) {
            specified = true;
            if (std.mem.startsWith(u8, applies, "sandbox:")) {
                if (std.mem.eql(u8, applies["sandbox:".len..], sandbox_name)) return true;
            } else if (std.mem.eql(u8, applies, sandbox_name)) return true;
        }
    }
    if (rule.sandbox_id) |id| {
        if (id.len > 0) {
            specified = true;
            if (std.mem.eql(u8, id, sandbox_name)) return true;
        }
    }
    return !specified;
}

fn ruleIsEditableForImport(rule: *const sandbox.backend.PolicyRule) bool {
    if (rule.editable) return true;
    // `editable` is optional in `sbx policy ls` JSON and the parser defaults an
    // omitted field to false. Real daemon records carry identifying metadata;
    // preserve compatibility with minimal synthetic fixtures that omit both.
    return rule.id == null and
        rule.policy_id == null and
        rule.policy_name == null and
        rule.applies_to == null and
        rule.origin == null and
        rule.sandbox_id == null and
        rule.provenance == null;
}

fn liveHasRule(live_rules: []const sandbox.backend.PolicyRule, sandbox_name: []const u8, decision: Decision, host: []const u8) bool {
    const decision_text = if (decision == .allow) "allow" else "deny";
    for (live_rules) |*rule| {
        if (!ruleIsSandboxScopedNetwork(rule, sandbox_name)) continue;
        if (!std.ascii.eqlIgnoreCase(rule.decision, decision_text)) continue;
        for (rule.resources) |resource| {
            if (std.ascii.eqlIgnoreCase(resource, host)) return true;
        }
    }
    return false;
}

/// Applies effective rules absent from `live_rules` via `SbxBackend`, counting
/// applied, skipped, and failed individual policy calls.
/// @implements(FLD-POL-001.I5#0c11694a)
/// @implements(FLD-POL-001.E2#8cce777f)
pub fn syncDeclaredPoliciesAgainst(
    allocator: std.mem.Allocator,
    backend: sandbox.backend.SbxBackend,
    sandbox_name: []const u8,
    policies: *const Policies,
    live_rules: []const sandbox.backend.PolicyRule,
) Error!SyncResult {
    try validateSyncInputs(sandbox_name, policies);
    var result = SyncResult{};
    for (policies.allow) |host| {
        if (liveHasRule(live_rules, sandbox_name, .allow, host)) {
            result.skipped += 1;
            continue;
        }
        switch (backend.allowNetwork(allocator, sandbox_name, host)) {
            .ok => result.applied += 1,
            .err => |be_val| {
                var be = be_val;
                be.deinit(allocator);
                result.failed += 1;
            },
        }
    }
    for (policies.deny) |host| {
        if (liveHasRule(live_rules, sandbox_name, .deny, host)) {
            result.skipped += 1;
            continue;
        }
        switch (backend.denyNetwork(allocator, sandbox_name, host)) {
            .ok => result.applied += 1,
            .err => |be_val| {
                var be = be_val;
                be.deinit(allocator);
                result.failed += 1;
            },
        }
    }
    return result;
}

/// Lists live sandbox rules and synchronizes every absent declared rule.
/// @implements(FLD-POL-001.I5#0c11694a)
/// @implements(FLD-POL-001.I8#2b46e726)
pub fn syncDeclaredPolicies(
    allocator: std.mem.Allocator,
    backend: sandbox.backend.SbxBackend,
    sandbox_name: []const u8,
    policies: *const Policies,
) Error!SyncResult {
    try validateSyncInputs(sandbox_name, policies);
    const live_rules = switch (backend.listPolicies(allocator, sandbox_name)) {
        .ok => |items| items,
        .err => |be_val| {
            var be = be_val;
            be.deinit(allocator);
            return error.BackendFailed;
        },
    };
    defer sandbox.backend.freeItems(sandbox.backend.PolicyRule, allocator, live_rules);
    return syncDeclaredPoliciesAgainst(allocator, backend, sandbox_name, policies, live_rules);
}

/// Formats a sanitized applied/skipped/failed summary (`FLD-POL-001.E2`).
pub fn summaryAlloc(allocator: std.mem.Allocator, result: SyncResult) Error![]u8 {
    return std.fmt.allocPrint(
        allocator,
        "policies: applied {d}, skipped {d}, failed {d}",
        .{ result.applied, result.skipped, result.failed },
    ) catch return error.OutOfMemory;
}

/// Extracts active sandbox-scoped network allow/deny rules without duplicates
/// or non-sandbox rules.
/// @implements(FLD-POL-001.I7#efcf0a0d)
pub fn extractSandboxPolicies(
    allocator: std.mem.Allocator,
    rules: []const sandbox.backend.PolicyRule,
    sandbox_name: []const u8,
) Error!Policies {
    security.input.validateSandboxName(sandbox_name) catch return error.InvalidSandbox;
    var out = Policies{};
    errdefer out.deinit(allocator);
    for (rules) |*rule| {
        if (!ruleIsSandboxScopedNetwork(rule, sandbox_name)) continue;
        if (!ruleIsEditableForImport(rule)) continue;
        const decision: Decision = if (std.ascii.eqlIgnoreCase(rule.decision, "allow"))
            .allow
        else if (std.ascii.eqlIgnoreCase(rule.decision, "deny"))
            .deny
        else
            continue;
        for (rule.resources) |resource| {
            security.input.validateHostname(resource) catch continue;
            out.addRule(allocator, decision, resource) catch |err| switch (err) {
                error.DuplicateHost, error.Conflict => continue,
                else => return err,
            };
        }
    }
    return out;
}

/// Runs `sbx policy ls <sandbox>` via `SbxBackend` and extracts importable rules.
/// @implements(FLD-POL-001.I7#efcf0a0d)
/// @implements(FLD-POL-001.I8#2b46e726)
pub fn importSandboxPolicies(
    allocator: std.mem.Allocator,
    backend: sandbox.backend.SbxBackend,
    sandbox_name: []const u8,
) Error!Policies {
    security.input.validateSandboxName(sandbox_name) catch return error.InvalidSandbox;
    const rules = switch (backend.listPolicies(allocator, sandbox_name)) {
        .ok => |items| items,
        .err => |be_val| {
            var be = be_val;
            be.deinit(allocator);
            return error.BackendFailed;
        },
    };
    defer sandbox.backend.freeItems(sandbox.backend.PolicyRule, allocator, rules);
    return extractSandboxPolicies(allocator, rules, sandbox_name);
}

/// Returns a read-only mount for `.perithek.yaml` when it resides inside the
/// workspace, otherwise null (`FLD-POL-001.I8`).
/// @implements(FLD-POL-001.I8#2b46e726)
pub fn readOnlyMountIfInsideWorkspace(
    allocator: std.mem.Allocator,
    io: std.Io,
    sbxenv_path: []const u8,
    workspace_path: []const u8,
) Error!?yaml_codec.Mount {
    const path = try sidecarPath(allocator, sbxenv_path);
    defer allocator.free(path);
    std.Io.Dir.cwd().access(io, path, .{}) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return error.ReadFailed,
    };
    var sidecar_buf: [std.fs.max_path_bytes]u8 = undefined;
    const sidecar_n = if (std.fs.path.isAbsolute(path))
        std.Io.Dir.realPathFileAbsolute(io, path, &sidecar_buf) catch return error.ReadFailed
    else
        std.Io.Dir.cwd().realPathFile(io, path, &sidecar_buf) catch return error.ReadFailed;
    const sidecar_real = sidecar_buf[0..sidecar_n];

    const sbxenv_dir = std.fs.path.dirname(sbxenv_path) orelse ".";
    const resolved_workspace = std.fs.path.resolveAlloc(allocator, &.{ sbxenv_dir, workspace_path }) catch return error.OutOfMemory;
    defer allocator.free(resolved_workspace);
    var workspace_buf: [std.fs.max_path_bytes]u8 = undefined;
    const workspace_n = if (std.fs.path.isAbsolute(resolved_workspace))
        std.Io.Dir.realPathFileAbsolute(io, resolved_workspace, &workspace_buf) catch return error.ReadFailed
    else
        std.Io.Dir.cwd().realPathFile(io, resolved_workspace, &workspace_buf) catch return error.ReadFailed;
    const workspace_real = workspace_buf[0..workspace_n];

    const inside = if (std.mem.eql(u8, workspace_real, "/"))
        std.mem.startsWith(u8, sidecar_real, "/")
    else
        std.mem.startsWith(u8, sidecar_real, workspace_real) and
            sidecar_real.len > workspace_real.len and
            sidecar_real[workspace_real.len] == '/';
    if (!inside) return null;
    const owned = allocator.dupe(u8, sidecar_real) catch return error.OutOfMemory;
    return yaml_codec.Mount{ .path = owned, .target = null, .read_only = true };
}

pub fn atomicWrite(io: std.Io, allocator: std.mem.Allocator, target_path: []const u8, bytes: []const u8, hooks: Hooks) Error!void {
    if (target_path.len == 0) return error.WriteFailed;
    const basename = std.fs.path.basename(target_path);
    if (basename.len == 0 or std.mem.eql(u8, basename, ".") or std.mem.eql(u8, basename, "..")) {
        return error.WriteFailed;
    }
    const dirname_raw = std.fs.path.dirname(target_path) orelse ".";
    const dirname = if (dirname_raw.len == 0) "." else dirname_raw;

    if (hooks.fault == .temp_create) return error.WriteFailed;

    const counter = temp_counter.fetchAdd(1, .monotonic);
    const pid = std.c.getpid();
    var random_bytes: [8]u8 = undefined;
    io.random(&random_bytes);
    const entropy = std.mem.readInt(u64, &random_bytes, .little);
    const temp_name = std.fmt.allocPrint(allocator, ".{s}.tmp.{d}.{d}.{x}", .{ basename, pid, counter, entropy }) catch return error.OutOfMemory;
    defer allocator.free(temp_name);
    const temp_path = if (std.mem.eql(u8, dirname, "."))
        allocator.dupe(u8, temp_name) catch return error.OutOfMemory
    else
        std.fs.path.join(allocator, &.{ dirname, temp_name }) catch return error.OutOfMemory;
    defer allocator.free(temp_path);

    var file = std.Io.Dir.cwd().createFile(io, temp_path, .{
        .exclusive = true,
        .truncate = true,
        .permissions = .fromMode(0o600),
    }) catch return error.WriteFailed;
    var file_open = true;
    var temp_exists = true;
    errdefer {
        if (file_open) file.close(io);
        if (temp_exists) std.Io.Dir.cwd().deleteFile(io, temp_path) catch |log_err| security.log.warn("failed to remove sidecar temp file", log_err);
    }

    if (hooks.fault == .write) return error.WriteFailed;
    file.writeStreamingAll(io, bytes) catch return error.WriteFailed;

    if (hooks.fault == .fsync) return error.FsyncFailed;
    file.sync(io) catch return error.FsyncFailed;

    file.close(io);
    file_open = false;

    if (hooks.fault == .rename) return error.RenameFailed;
    std.Io.Dir.cwd().rename(temp_path, std.Io.Dir.cwd(), target_path, io) catch return error.RenameFailed;
    temp_exists = false;

    syncDirectoryBestEffort(io, dirname);
}

fn syncDirectoryBestEffort(io: std.Io, dirname: []const u8) void {
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return;
    const dir = if (std.fs.path.isAbsolute(dirname))
        std.Io.Dir.openDirAbsolute(io, dirname, .{}) catch return
    else
        std.Io.Dir.cwd().openDir(io, dirname, .{}) catch return;
    defer dir.close(io);
    _ = std.c.fsync(dir.handle);
}

fn testAbsPath(tmp: *std.testing.TmpDir, allocator: std.mem.Allocator, sub: []const u8) ![]u8 {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(std.testing.io, &buf);
    if (sub.len == 0) return allocator.dupe(u8, buf[0..n]);
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ buf[0..n], sub });
}

fn sidecarListHasTempFile(base: std.Io.Dir) !bool {
    var dir = try base.openDir(std.testing.io, ".", .{ .iterate = true });
    defer dir.close(std.testing.io);
    var it = dir.iterate();
    while (try it.next(std.testing.io)) |entry| {
        if (std.mem.indexOf(u8, entry.name, ".tmp.") != null) return true;
    }
    return false;
}

fn readFixture(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
}

test "FLD-POL-001.I1 sidecar path strict schema parse serialize and fixture round-trip" {
    // @test(FLD-POL-001.I1#0f8a46d9)
    const allocator = std.testing.allocator;
    const p_default = try sidecarPath(allocator, "./sbxenv.yaml");
    defer allocator.free(p_default);
    try std.testing.expectEqualStrings("./.perithek.yaml", p_default);
    const p_bare = try sidecarPath(allocator, "sbxenv.yaml");
    defer allocator.free(p_bare);
    try std.testing.expectEqualStrings("./.perithek.yaml", p_bare);
    const p_abs = try sidecarPath(allocator, "/work/api/sbxenv.yaml");
    defer allocator.free(p_abs);
    try std.testing.expectEqualStrings("/work/api/.perithek.yaml", p_abs);

    const fixture = try readFixture(allocator, "testdata/sbxenv/perithek_sidecar.yaml");
    defer allocator.free(fixture);
    var parsed = try Sidecar.parse(allocator, fixture);
    defer parsed.deinit(allocator);
    try std.testing.expectEqualStrings("team.yaml", parsed.template.?);
    try std.testing.expectEqual(@as(usize, 2), parsed.policies.allow.len);
    try std.testing.expectEqualStrings("api.github.com", parsed.policies.allow[0]);
    try std.testing.expectEqualStrings("registry.npmjs.org", parsed.policies.allow[1]);
    try std.testing.expectEqual(@as(usize, 1), parsed.policies.deny.len);
    try std.testing.expectEqualStrings("telemetry.example.com", parsed.policies.deny[0]);
    try std.testing.expect(parsed.isActive());

    const out = try parsed.serialize(allocator);
    defer allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "schemaVersion: \"1\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "template: \"team.yaml\"") != null);
    var reparsed = try Sidecar.parse(allocator, out);
    defer reparsed.deinit(allocator);
    try std.testing.expectEqualStrings(parsed.template.?, reparsed.template.?);
    try std.testing.expectEqual(@as(usize, 2), reparsed.policies.allow.len);
    try std.testing.expectEqual(@as(usize, 1), reparsed.policies.deny.len);

    // Empty policies and template still serialize a valid schema document.
    var empty = Sidecar.initEmpty();
    defer empty.deinit(allocator);
    try std.testing.expect(!empty.isActive());
    const empty_out = try empty.serialize(allocator);
    defer allocator.free(empty_out);
    var empty_reparsed = try Sidecar.parse(allocator, empty_out);
    defer empty_reparsed.deinit(allocator);
    try std.testing.expect(empty_reparsed.template == null);
    try std.testing.expect(empty_reparsed.policies.isEmpty());
}

test "FLD-POL-001.E1 rejects malformed YAML unknown keys bad schema invalid template and hosts" {
    // @test(FLD-POL-001.E1#96b7df21)
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.MalformedYaml, Sidecar.parse(allocator, "schemaVersion: [unclosed\n"));
    try std.testing.expectError(error.InvalidSchema, Sidecar.parse(allocator, "policies: { allow: [api.github.com] }\n"));
    try std.testing.expectError(error.InvalidSchema, Sidecar.parse(allocator, "schemaVersion: \"2\"\n"));
    try std.testing.expectError(error.InvalidSchema, Sidecar.parse(allocator, "schemaVersion: [1]\n"));
    try std.testing.expectError(error.UnknownKey, Sidecar.parse(allocator, "schemaVersion: \"1\"\nnetwork: strict\n"));
    try std.testing.expectError(error.UnknownKey, Sidecar.parse(allocator, "schemaVersion: \"1\"\npolicies:\n  block: [api.github.com]\n"));
    try std.testing.expectError(error.MalformedYaml, Sidecar.parse(allocator, "schemaVersion: \"1\"\nschemaVersion: \"1\"\n"));
    try std.testing.expectError(error.InvalidSchema, Sidecar.parse(allocator, "schemaVersion: \"1\"\npolicies: \"bad\"\n"));
    try std.testing.expectError(error.InvalidTemplate, Sidecar.parse(allocator, "schemaVersion: \"1\"\ntemplate: { name: team.yaml }\n"));

    const bad_templates = [_][]const u8{
        "\"\"",              "\".yaml\"",      "\".yml\"",      "\"../evil.yaml\"",
        "\"sub/team.yaml\"", "\"-team.yaml\"", "\"a..b.yaml\"", "\"bad\\u0001.yaml\"",
    };
    for (bad_templates) |tpl| {
        const text = try std.fmt.allocPrint(allocator, "schemaVersion: \"1\"\ntemplate: {s}\n", .{tpl});
        defer allocator.free(text);
        try std.testing.expectError(error.InvalidTemplate, Sidecar.parse(allocator, text));
    }
    try std.testing.expectEqualStrings("team", try templateStem("team.yaml"));
    try std.testing.expectEqualStrings("team", try templateStem("team.yml"));
    try std.testing.expectEqualStrings("team", try templateStem("team"));
    try std.testing.expectError(error.InvalidTemplate, templateStem(".yaml"));
    try std.testing.expectError(error.InvalidTemplate, templateStem(".yml"));

    const bad_hosts = [_][]const u8{
        "-flag.example.com",    "bad host.example.com", "bad\\u0001.example.com",  "bad\\u0080.example.com",
        "bad,host.example.com", "api..example.com",     "https://api.example.com",
    };
    for (bad_hosts) |host| {
        const text = try std.fmt.allocPrint(allocator, "schemaVersion: \"1\"\npolicies:\n  allow:\n    - \"{s}\"\n", .{host});
        defer allocator.free(text);
        try std.testing.expectError(error.InvalidHost, Sidecar.parse(allocator, text));
    }

    // Control characters and non-string sequence items are rejected.
    try std.testing.expectError(error.MalformedYaml, Sidecar.parse(allocator, "schemaVersion: \"1\"\npolicies:\n  allow:\n    - \"bad\x1b[31m.example.com\"\n"));
    try std.testing.expectError(error.InvalidHost, Sidecar.parse(allocator, "schemaVersion: \"1\"\npolicies:\n  allow:\n    - 123\n    - [nested]\n"));
    try std.testing.expectError(error.InvalidHost, Sidecar.parse(allocator, "schemaVersion: \"1\"\npolicies:\n  allow: api.github.com\n"));
}

test "FLD-POL-001.I2 validates normalized duplicate and opposite allow deny conflicts" {
    // @test(FLD-POL-001.I2#0b6003a1)
    const allocator = std.testing.allocator;
    try std.testing.expectError(
        error.DuplicateHost,
        Sidecar.parse(allocator, "schemaVersion: \"1\"\npolicies:\n  allow:\n    - api.github.com\n    - API.GITHUB.COM\n"),
    );
    try std.testing.expectError(
        error.DuplicateHost,
        Sidecar.parse(allocator, "schemaVersion: \"1\"\npolicies:\n  deny:\n    - telemetry.example.com\n    - Telemetry.Example.Com\n"),
    );
    try std.testing.expectError(
        error.Conflict,
        Sidecar.parse(allocator, "schemaVersion: \"1\"\npolicies:\n  allow:\n    - api.github.com\n  deny:\n    - API.github.com\n"),
    );
    var ok = try Sidecar.parse(allocator, "schemaVersion: \"1\"\npolicies:\n  allow:\n    - \"**.example.com\"\n    - api.github.com:443\n  deny:\n    - telemetry.example.com\n");
    defer ok.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), ok.policies.allow.len);

    var manual = Sidecar.initEmpty();
    defer manual.deinit(allocator);
    try manual.addRule(allocator, .allow, "api.github.com");
    try std.testing.expectError(error.DuplicateHost, manual.addRule(allocator, .allow, "API.GITHUB.COM"));
    try std.testing.expectError(error.Conflict, manual.addRule(allocator, .deny, "api.github.com"));
    try std.testing.expectError(error.InvalidHost, manual.addRule(allocator, .deny, "-bad.example.com"));
}

test "FLD-POL-001.I3 resolves template sidecar first merges inherited then local and local overrides decision" {
    // @test(FLD-POL-001.I3#74a2488c)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "# perithek-template: legacy.yaml\nschemaVersion: 1\n" });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".perithek.yaml",
        .data =
        \\schemaVersion: "1"
        \\template: "team.yaml"
        \\policies:
        \\  allow:
        \\    - "local.example.com"
        \\    - "override.example.com"
        \\  deny:
        \\    - "shared.example.com"
        \\
        ,
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.perithek.yaml",
        .data =
        \\schemaVersion: "1"
        \\policies:
        \\  allow:
        \\    - "api.github.com"
        \\    - "shared.example.com"
        \\    - "switch.example.com"
        \\  deny:
        \\    - "telemetry.example.com"
        \\    - "override.example.com"
        \\
        ,
    });
    const local_sbxenv = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_sbxenv);
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);

    const resolved = try resolveTemplateFilename(allocator, std.testing.io, local_sbxenv, "legacy.yaml");
    defer if (resolved) |value| allocator.free(value);
    try std.testing.expectEqualStrings("team.yaml", resolved.?);

    var effective = try loadEffectivePolicies(allocator, std.testing.io, local_sbxenv, templates_dir, "legacy.yaml");
    defer effective.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 4), effective.allow.len);
    try std.testing.expectEqualStrings("api.github.com", effective.allow[0]);
    try std.testing.expectEqualStrings("switch.example.com", effective.allow[1]);
    try std.testing.expectEqualStrings("local.example.com", effective.allow[2]);
    try std.testing.expectEqualStrings("override.example.com", effective.allow[3]);
    try std.testing.expectEqual(@as(usize, 2), effective.deny.len);
    try std.testing.expectEqualStrings("telemetry.example.com", effective.deny[0]);
    try std.testing.expectEqualStrings("shared.example.com", effective.deny[1]);
    // Ensure no normalized host appears in both effective lists.
    for (effective.allow) |a| {
        for (effective.deny) |d| {
            try std.testing.expect(!std.ascii.eqlIgnoreCase(a, d));
        }
    }

    // Legacy fallback applies only when sidecar omits template.
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/legacy.perithek.yaml", .data = "schemaVersion: \"1\"\npolicies:\n  deny:\n    - \"legacy-deny.example.com\"\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = ".perithek.yaml", .data = "schemaVersion: \"1\"\n" });
    const legacy_resolved = try resolveTemplateFilename(allocator, std.testing.io, local_sbxenv, "legacy.yaml");
    defer if (legacy_resolved) |value| allocator.free(value);
    try std.testing.expectEqualStrings("legacy.yaml", legacy_resolved.?);
    var legacy_effective = try loadEffectivePolicies(allocator, std.testing.io, local_sbxenv, templates_dir, "legacy.yaml");
    defer legacy_effective.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), legacy_effective.deny.len);
    try std.testing.expectEqualStrings("legacy-deny.example.com", legacy_effective.deny[0]);

    // Missing local sidecar falls back to legacy header too.
    try tmp.dir.deleteFile(std.testing.io, ".perithek.yaml");
    const fallback = try resolveTemplateFilename(allocator, std.testing.io, local_sbxenv, "legacy.yaml");
    defer if (fallback) |value| allocator.free(value);
    try std.testing.expectEqualStrings("legacy.yaml", fallback.?);

    // Malformed local sidecar is rejected before resolution.
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = ".perithek.yaml", .data = "schemaVersion: [bad\n" });
    try std.testing.expectError(error.MalformedYaml, resolveTemplateFilename(allocator, std.testing.io, local_sbxenv, "legacy.yaml"));
}

test "FLD-POL-001.I4 S2 saveLocal omits empty sidecars removes stale empty and keeps sbxenv clean" {
    // @test(FLD-POL-001.I4#067802ea)
    // @test(FLD-POL-001.S2#5dc2f260)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const sbxenv_original =
        \\schemaVersion: 1
        \\name: claude-api
        \\agent: claude
        \\workspace: .
        \\kits:
        \\  - go
        \\sandboxOptions:
        \\  writableEnvFiles: false
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = sbxenv_original });
    const local_sbxenv = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_sbxenv);

    // Empty sidecar is not created.
    var empty = Sidecar.initEmpty();
    defer empty.deinit(allocator);
    try saveLocal(std.testing.io, allocator, local_sbxenv, &empty, .{});
    try std.testing.expectError(error.FileNotFound, tmp.dir.readFileAlloc(std.testing.io, ".perithek.yaml", allocator, .limited(1024 * 1024)));

    // Explicit save removes a stale empty sidecar.
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = ".perithek.yaml", .data = "schemaVersion: \"1\"\n" });
    try saveLocal(std.testing.io, allocator, local_sbxenv, &empty, .{});
    try std.testing.expectError(error.FileNotFound, tmp.dir.readFileAlloc(std.testing.io, ".perithek.yaml", allocator, .limited(1024 * 1024)));

    // Import sandbox-scoped network rules, save into sidecar, leave sbxenv untouched.
    const fixture_json =
        \\{"rules":[
        \\  {"decision":"allow","resource_type":"network","resources":["registry.npmjs.org"],"scope":"sandbox:claude-api","applies_to":"sandbox:claude-api","status":"active","editable":true,"sandbox_id":"claude-api"},
        \\  {"decision":"allow","resource_type":"network","resources":["global.example.com"],"scope":"global","status":"active"}
        \\]}
    ;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .policy_ls_json = fixture_json });
    const backend = fake.asBackend();
    var imported = try importSandboxPolicies(allocator, backend, "claude-api");
    defer imported.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), imported.allow.len);
    try std.testing.expectEqualStrings("registry.npmjs.org", imported.allow[0]);

    var sidecar = Sidecar.initEmpty();
    defer sidecar.deinit(allocator);
    for (imported.allow) |host| try sidecar.policies.addRule(allocator, .allow, host);
    for (imported.deny) |host| try sidecar.policies.addRule(allocator, .deny, host);
    try saveLocal(std.testing.io, allocator, local_sbxenv, &sidecar, .{});
    const written_sidecar = try tmp.dir.readFileAlloc(std.testing.io, ".perithek.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(written_sidecar);
    try std.testing.expect(std.mem.indexOf(u8, written_sidecar, "registry.npmjs.org") != null);
    const sbxenv_after = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(sbxenv_after);
    try std.testing.expectEqualStrings(sbxenv_original, sbxenv_after);
    try std.testing.expect(std.mem.indexOf(u8, sbxenv_after, "policies") == null);
    try std.testing.expect(std.mem.indexOf(u8, sbxenv_after, "# perithek-policy:") == null);
    try std.testing.expect(!try sidecarListHasTempFile(tmp.dir));

    // Atomic writer faults preserve prior sidecar and leave no temp files.
    const prior = written_sidecar;
    const cases = [_]struct { fault: Fault, expected: anyerror }{
        .{ .fault = .temp_create, .expected = error.WriteFailed },
        .{ .fault = .write, .expected = error.WriteFailed },
        .{ .fault = .fsync, .expected = error.FsyncFailed },
        .{ .fault = .rename, .expected = error.RenameFailed },
    };
    for (cases) |case| {
        var fail_sidecar = Sidecar.initEmpty();
        defer fail_sidecar.deinit(allocator);
        try fail_sidecar.policies.addRule(allocator, .deny, "changed.example.com");
        try std.testing.expectError(case.expected, saveLocal(std.testing.io, allocator, local_sbxenv, &fail_sidecar, .{ .fault = case.fault }));
        const after = try tmp.dir.readFileAlloc(std.testing.io, ".perithek.yaml", allocator, .limited(1024 * 1024));
        defer allocator.free(after);
        try std.testing.expectEqualStrings(prior, after);
        try std.testing.expect(!try sidecarListHasTempFile(tmp.dir));
    }
}

test "FLD-POL-001.I5 S1 syncDeclaredPolicies applies only absent rules in sandbox scope with counts" {
    // @test(FLD-POL-001.I5#0c11694a)
    // @test(FLD-POL-001.S1#73a67795)
    const allocator = std.testing.allocator;
    const live_json =
        \\{"rules":[
        \\  {"decision":"allow","resource_type":"network","resources":["api.github.com"],"scope":"sandbox:claude-api","applies_to":"sandbox:claude-api","status":"active","editable":true,"sandbox_id":"claude-api"},
        \\  {"decision":"allow","resource_type":"network","resources":["global.example.com"],"scope":"global","status":"active"},
        \\  {"decision":"deny","resource_type":"network","resources":["other.example.com"],"scope":"sandbox:other","status":"active","sandbox_id":"other"}
        \\]}
    ;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .policy_ls_json = live_json });
    const backend = fake.asBackend();
    var policies = Policies{};
    defer policies.deinit(allocator);
    try policies.addRule(allocator, .allow, "api.github.com");
    try policies.addRule(allocator, .allow, "absent.example.com");
    try policies.addRule(allocator, .allow, "global.example.com");
    try policies.addRule(allocator, .deny, "telemetry.example.com");

    const result = try syncDeclaredPolicies(allocator, backend, "claude-api", &policies);
    try std.testing.expectEqual(@as(usize, 3), result.applied);
    try std.testing.expectEqual(@as(usize, 1), result.skipped);
    try std.testing.expectEqual(@as(usize, 0), result.failed);
    try std.testing.expectEqual(@as(usize, 1), fake.policy_list_calls);
    try std.testing.expectEqual(@as(usize, 2), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 1), fake.deny_calls);
    try std.testing.expectEqualStrings("claude-api", fake.lastSandbox());
    try std.testing.expectEqualStrings("telemetry.example.com", fake.lastHost());

    // Scenario S1: fresh project with clean sbxenv and sidecar policies applies both calls.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const sbxenv_text =
        \\schemaVersion: 1
        \\name: claude-api
        \\agent: claude
        \\workspace: .
        \\sandboxOptions:
        \\  writableEnvFiles: false
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = sbxenv_text });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".perithek.yaml",
        .data = "schemaVersion: \"1\"\npolicies:\n  allow:\n    - api.github.com\n  deny:\n    - telemetry.example.com\n",
    });
    const local_sbxenv_s1 = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_sbxenv_s1);
    var s1_policies = try loadEffectivePolicies(allocator, std.testing.io, local_sbxenv_s1, null, null);
    defer s1_policies.deinit(allocator);
    var fake_s1 = sandbox.fake_backend.FakeSbxBackend.init(.{});
    const s1_result = try syncDeclaredPolicies(allocator, fake_s1.asBackend(), "claude-api", &s1_policies);
    try std.testing.expectEqual(@as(usize, 2), s1_result.applied);
    try std.testing.expectEqual(@as(usize, 0), s1_result.skipped);
    try std.testing.expectEqual(@as(usize, 0), s1_result.failed);
    try std.testing.expectEqual(@as(usize, 1), fake_s1.allow_calls);
    try std.testing.expectEqual(@as(usize, 1), fake_s1.deny_calls);
    try std.testing.expectEqualStrings("claude-api", fake_s1.lastSandbox());
    const sbxenv_after_s1 = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(sbxenv_after_s1);
    try std.testing.expectEqualStrings(sbxenv_text, sbxenv_after_s1);
    try std.testing.expect(std.mem.indexOf(u8, sbxenv_after_s1, "policies") == null);
    try std.testing.expect(std.mem.indexOf(u8, sbxenv_after_s1, "# perithek-policy:") == null);
}

test "FLD-POL-001.I6 local sidecar save then sync keeps file data intact" {
    // @test(FLD-POL-001.I6#55163b78)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    const local_sbxenv = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_sbxenv);

    var sidecar = Sidecar.initEmpty();
    defer sidecar.deinit(allocator);
    try sidecar.addRule(allocator, .allow, "api.openai.com");
    try saveLocal(std.testing.io, allocator, local_sbxenv, &sidecar, .{});
    const saved_bytes = try tmp.dir.readFileAlloc(std.testing.io, ".perithek.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(saved_bytes);

    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    var effective = try loadEffectivePolicies(allocator, std.testing.io, local_sbxenv, null, null);
    defer effective.deinit(allocator);
    const result = try syncDeclaredPolicies(allocator, fake.asBackend(), "demo", &effective);
    try std.testing.expectEqual(@as(usize, 1), result.applied);
    try std.testing.expectEqual(@as(usize, 0), result.failed);
    const after_sync = try tmp.dir.readFileAlloc(std.testing.io, ".perithek.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(after_sync);
    try std.testing.expectEqualStrings(saved_bytes, after_sync);
}

test "FLD-POL-001.I7 importSandboxPolicies extracts active sandbox network allow deny without dupes" {
    // @test(FLD-POL-001.I7#efcf0a0d)
    const allocator = std.testing.allocator;
    const fixture_json =
        \\{"rules":[
        \\  {"decision":"allow","resource_type":"network","resources":["registry.npmjs.org","api.github.com","registry.npmjs.org"],"scope":"sandbox:claude-api","applies_to":"sandbox:claude-api","status":"active","editable":true,"sandbox_id":"claude-api"},
        \\  {"decision":"deny","resource_type":"network","resources":["telemetry.example.com"],"scope":"sandbox:claude-api","status":"active","editable":true,"sandbox_id":"claude-api"},
        \\  {"decision":"allow","resource_type":"filesystem:read","resources":["**"],"scope":"sandbox:claude-api","status":"active"},
        \\  {"decision":"allow","resource_type":"network","resources":["global.example.com"],"scope":"global","status":"active"},
        \\  {"decision":"deny","resource_type":"network","resources":["org.example.com"],"scope":"org:acme","status":"active"},
        \\  {"decision":"allow","resource_type":"network","resources":["kit.example.com"],"scope":"sandbox:claude-api","status":"active","provenance":{"created_via":"provisioned"}},
        \\  {"decision":"allow","resource_type":"network","resources":["disabled.example.com"],"scope":"sandbox:claude-api","status":"disabled"},
        \\  {"decision":"allow","resource_type":"network","resources":["API.GITHUB.COM"],"scope":"sandbox:claude-api","status":"active"}
        \\]}
    ;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .policy_ls_json = fixture_json });
    var imported = try importSandboxPolicies(allocator, fake.asBackend(), "claude-api");
    defer imported.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), imported.allow.len);
    try std.testing.expectEqualStrings("registry.npmjs.org", imported.allow[0]);
    try std.testing.expectEqualStrings("api.github.com", imported.allow[1]);
    try std.testing.expectEqual(@as(usize, 1), imported.deny.len);
    try std.testing.expectEqualStrings("telemetry.example.com", imported.deny[0]);
    try std.testing.expectEqual(@as(usize, 1), fake.policy_list_calls);
}

test "FLD-POL-001.I8 validates before backend invocation and provides read-only sidecar guard" {
    // @test(FLD-POL-001.I8#2b46e726)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    const backend = fake.asBackend();

    var bad = Policies{};
    defer bad.deinit(allocator);
    bad.allow = try allocator.alloc([]u8, 1);
    bad.allow[0] = try allocator.dupe(u8, "-flag.example.com");
    try std.testing.expectError(error.InvalidHost, syncDeclaredPolicies(allocator, backend, "claude-api", &bad));
    try std.testing.expectError(error.InvalidSandbox, importSandboxPolicies(allocator, backend, "-bad"));
    try std.testing.expectEqual(@as(usize, 0), fake.policy_list_calls);
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 0), fake.deny_calls);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nworkspace: .\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = ".perithek.yaml", .data = "schemaVersion: \"1\"\npolicies:\n  allow:\n    - api.github.com\n" });
    try tmp.dir.createDirPath(std.testing.io, "sub");
    const sbxenv_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(sbxenv_path);
    const workspace_path = try testAbsPath(&tmp, allocator, "");
    defer allocator.free(workspace_path);
    const sub_workspace = try testAbsPath(&tmp, allocator, "sub");
    defer allocator.free(sub_workspace);
    const sidecar_abs = try testAbsPath(&tmp, allocator, ".perithek.yaml");
    defer allocator.free(sidecar_abs);

    var guard = (try readOnlyMountIfInsideWorkspace(allocator, std.testing.io, sbxenv_path, workspace_path)).?;
    defer guard.deinit(allocator);
    try std.testing.expect(guard.read_only);
    try std.testing.expectEqualStrings(sidecar_abs, guard.path);
    try std.testing.expect(guard.target == null);

    try std.testing.expect((try readOnlyMountIfInsideWorkspace(allocator, std.testing.io, sbxenv_path, sub_workspace)) == null);
}

test "FLD-POL-001.I8 resolves relative workspace_path against dirname(sbxenv_path)" {
    // @test(FLD-POL-001.I8#2b46e726)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nworkspace: .\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = ".perithek.yaml", .data = "schemaVersion: \"1\"\npolicies:\n  allow:\n    - api.github.com\n" });
    const sbxenv_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(sbxenv_path);
    const sidecar_abs = try testAbsPath(&tmp, allocator, ".perithek.yaml");
    defer allocator.free(sidecar_abs);
    // Temp dir is outside process cwd; "." must resolve relative to sbxenv_path dirname.
    var mount = (try readOnlyMountIfInsideWorkspace(allocator, std.testing.io, sbxenv_path, ".")).?;
    defer mount.deinit(allocator);
    try std.testing.expect(mount.read_only);
    try std.testing.expectEqualStrings(sidecar_abs, mount.path);
    try std.testing.expect(mount.target == null);
}

test "FLD-POL-001.I7 imports host-captured real_v054 policy ls fixture filtering non-sandbox rules" {
    // @test(FLD-POL-001.I7#efcf0a0d)
    const allocator = std.testing.allocator;
    const fixture = try readFixture(allocator, "testdata/sbx/json/real_v054_policy_ls.json");
    defer allocator.free(fixture);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .policy_ls_json = fixture });
    var imported = try importSandboxPolicies(allocator, fake.asBackend(), "opencode-perithek");
    defer imported.deinit(allocator);
    // Only the editable sandbox-scoped network rule ([**]) is importable; kit,
    // global default-deny, filesystem rules, and "*" (rejected by host validation) are excluded.
    try std.testing.expectEqual(@as(usize, 1), imported.allow.len);
    try std.testing.expectEqualStrings("**", imported.allow[0]);
    try std.testing.expectEqual(@as(usize, 0), imported.deny.len);
    try std.testing.expectEqual(@as(usize, 1), fake.policy_list_calls);
}

test "FLD-POL-001.I7 layer token boundaries and org policy_name/id prefixes exclude outer rules" {
    // @test(FLD-POL-001.I7#efcf0a0d)
    const allocator = std.testing.allocator;
    const fixture_json =
        \\{"rules":[
        \\  {"decision":"allow","resource_type":"network","resources":["kit-layer.example.com"],"scope":"sandbox:claude-api","layer":"kit","status":"active"},
        \\  {"decision":"allow","resource_type":"network","resources":["kit-token.example.com"],"scope":"sandbox:claude-api","layer":"kit:extra","status":"active"},
        \\  {"decision":"allow","resource_type":"network","resources":["org-token.example.com"],"scope":"sandbox:claude-api","layer":"org:acme","status":"active"},
        \\  {"decision":"allow","resource_type":"network","resources":["global-token.example.com"],"scope":"sandbox:claude-api","layer":"global:extra","status":"active"},
        \\  {"decision":"allow","resource_type":"network","resources":["kitten-layer.example.com"],"scope":"sandbox:claude-api","layer":"kitten","status":"active"},
        \\  {"decision":"allow","resource_type":"network","resources":["org-layer.example.com"],"scope":"sandbox:claude-api","layer":"organization","status":"active"},
        \\  {"decision":"allow","resource_type":"network","resources":["global-layer.example.com"],"scope":"sandbox:claude-api","layer":"globalized","status":"active"},
        \\  {"decision":"allow","resource_type":"network","resources":["org-name.example.com"],"scope":"sandbox:claude-api","layer":"local","policy_name":"org:acme","status":"active"},
        \\  {"decision":"allow","resource_type":"network","resources":["org-id.example.com"],"scope":"sandbox:claude-api","layer":"local","id":"org:acme","status":"active"},
        \\  {"decision":"allow","resource_type":"network","resources":["scoped.example.com"],"scope":"sandbox:claude-api","layer":"local","status":"active"}
        \\]}
    ;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .policy_ls_json = fixture_json });
    var imported = try importSandboxPolicies(allocator, fake.asBackend(), "claude-api");
    defer imported.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 4), imported.allow.len);
    try std.testing.expectEqualStrings("kitten-layer.example.com", imported.allow[0]);
    try std.testing.expectEqualStrings("org-layer.example.com", imported.allow[1]);
    try std.testing.expectEqualStrings("global-layer.example.com", imported.allow[2]);
    try std.testing.expectEqualStrings("scoped.example.com", imported.allow[3]);
    try std.testing.expectEqual(@as(usize, 0), imported.deny.len);
}

test "FLD-POL-001.E2 sync reports applied skipped failed counts sanitized without sidecar data loss" {
    // @test(FLD-POL-001.E2#8cce777f)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    fake.forced_error_kind = .non_zero_exit;
    const backend = fake.asBackend();
    var policies = Policies{};
    defer policies.deinit(allocator);
    try policies.addRule(allocator, .allow, "api.github.com");
    try policies.addRule(allocator, .deny, "telemetry.example.com");

    const result = try syncDeclaredPoliciesAgainst(allocator, backend, "claude-api", &policies, &.{});
    try std.testing.expectEqual(@as(usize, 0), result.applied);
    try std.testing.expectEqual(@as(usize, 0), result.skipped);
    try std.testing.expectEqual(@as(usize, 2), result.failed);
    const summary = try summaryAlloc(allocator, result);
    defer allocator.free(summary);
    try std.testing.expect(std.mem.indexOf(u8, summary, "applied 0") != null);
    try std.testing.expect(std.mem.indexOf(u8, summary, "skipped 0") != null);
    try std.testing.expect(std.mem.indexOf(u8, summary, "failed 2") != null);
    try std.testing.expect(std.mem.indexOfScalar(u8, summary, 0x1b) == null);
}

fn clonePoliciesForTest(allocator: std.mem.Allocator, src: *const Policies) Error!Policies {
    var out = Policies{};
    errdefer out.deinit(allocator);
    for (src.allow) |host| try out.addRule(allocator, .allow, host);
    for (src.deny) |host| try out.addRule(allocator, .deny, host);
    return out;
}

fn containsHostCaseInsensitive(list: []const []u8, needle: []const u8) bool {
    for (list) |host| {
        if (std.ascii.eqlIgnoreCase(host, needle)) return true;
    }
    return false;
}

test "FLD-POL-001 OOM: sidecar parse serialize save and effective merge clean up allocation failures" {
    // @test(FLD-POL-001.I1#0f8a46d9)
    // @test(FLD-POL-001.I3#74a2488c)
    // @test(FLD-POL-001.I4#067802ea)
    const allocator = std.testing.allocator;
    const fixture = try readFixture(allocator, "testdata/sbxenv/perithek_sidecar.yaml");
    defer allocator.free(fixture);
    const real_ls_json = try readFixture(allocator, "testdata/sbx/json/real_v054_policy_ls.json");
    defer allocator.free(real_ls_json);
    const real_rules = try sandbox.json_parsers.parsePolicyLs(allocator, real_ls_json);
    defer sandbox.backend.freeItems(sandbox.backend.PolicyRule, allocator, real_rules);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.perithek.yaml",
        .data =
        \\schemaVersion: "1"
        \\policies:
        \\  allow:
        \\    - "inherited.example.com"
        \\    - "shared.example.com"
        \\  deny:
        \\    - "inherited-deny.example.com"
        \\
        ,
    });
    const sbxenv_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(sbxenv_path);
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);

    const Runner = struct {
        fn run(
            a: std.mem.Allocator,
            text: []const u8,
            target: []const u8,
            templates: []const u8,
            rules: []const sandbox.backend.PolicyRule,
        ) !void {
            var parsed = try Sidecar.parse(a, text);
            defer parsed.deinit(a);
            const out = try parsed.serialize(a);
            defer a.free(out);
            try saveLocal(std.testing.io, a, target, &parsed, .{});
            const resolved = try resolveTemplateFilename(a, std.testing.io, target, "legacy.yaml");
            defer if (resolved) |value| a.free(value);
            var effective = try loadEffectivePolicies(a, std.testing.io, target, templates, "legacy.yaml");
            defer effective.deinit(a);
            try std.testing.expectEqual(@as(usize, 6), effective.total());
            var extracted = try extractSandboxPolicies(a, rules, "opencode-perithek");
            defer extracted.deinit(a);
            const mount = try readOnlyMountIfInsideWorkspace(a, std.testing.io, target, ".");
            defer if (mount) |m| {
                var guard = m;
                guard.deinit(a);
            };
            try std.testing.expect(mount != null);
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Runner.run, .{ fixture, sbxenv_path, templates_dir, real_rules });
}

test "FLD-POL-001 property: randomized sidecar parse serialize and merge preserves decisions without conflicts" {
    // @test(FLD-POL-001.I1#0f8a46d9)
    // @test(FLD-POL-001.I2#0b6003a1)
    // @test(FLD-POL-001.I3#74a2488c)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, iter: u32) !void {
            var template_policies = Policies{};
            defer template_policies.deinit(allocator);
            var local_policies = Policies{};
            defer local_policies.deinit(allocator);
            const tpl_count = rng.intRangeAtMost(usize, 1, 4);
            const local_count = rng.intRangeAtMost(usize, 1, 4);
            var tpl_decisions: [4]Decision = undefined;
            for (0..tpl_count) |i| {
                const host = try std.fmt.allocPrint(allocator, "tpl-{d}-{d}.example.com", .{ iter, i });
                defer allocator.free(host);
                const decision: Decision = if (rng.boolean()) .allow else .deny;
                tpl_decisions[i] = decision;
                try template_policies.addRule(allocator, decision, host);
            }
            for (0..local_count) |i| {
                const decision: Decision = if (rng.boolean()) .allow else .deny;
                if (i < tpl_count and rng.boolean()) {
                    // Override an inherited host with a possibly opposite decision.
                    const host = try std.fmt.allocPrint(allocator, "tpl-{d}-{d}.example.com", .{ iter, i });
                    defer allocator.free(host);
                    try local_policies.addRule(allocator, decision, host);
                } else {
                    const host = try std.fmt.allocPrint(allocator, "loc-{d}-{d}.example.com", .{ iter, i });
                    defer allocator.free(host);
                    try local_policies.addRule(allocator, decision, host);
                }
            }
            var sidecar = Sidecar{
                .template = try std.fmt.allocPrint(allocator, "tpl-{d}.yaml", .{iter}),
                .policies = .{},
            };
            defer sidecar.deinit(allocator);
            sidecar.policies = try clonePoliciesForTest(allocator, &local_policies);
            const out = try sidecar.serialize(allocator);
            defer allocator.free(out);
            var reparsed = try Sidecar.parse(allocator, out);
            defer reparsed.deinit(allocator);
            try std.testing.expectEqualStrings(sidecar.template.?, reparsed.template.?);
            try std.testing.expectEqual(local_policies.total(), reparsed.policies.total());

            var merged = try mergePolicies(allocator, &template_policies, &local_policies);
            defer merged.deinit(allocator);
            // Local decision always wins for overridden hosts.
            for (local_policies.allow) |host| {
                try std.testing.expect(containsHostCaseInsensitive(merged.allow, host));
                try std.testing.expect(!containsHostCaseInsensitive(merged.deny, host));
            }
            for (local_policies.deny) |host| {
                try std.testing.expect(containsHostCaseInsensitive(merged.deny, host));
                try std.testing.expect(!containsHostCaseInsensitive(merged.allow, host));
            }
            // No duplicates/conflicts remain.
            for (merged.allow, 0..) |a, i| {
                for (merged.allow[i + 1 ..]) |b| try std.testing.expect(!std.ascii.eqlIgnoreCase(a, b));
                for (merged.deny) |d| try std.testing.expect(!std.ascii.eqlIgnoreCase(a, d));
            }
            for (merged.deny, 0..) |a, i| {
                for (merged.deny[i + 1 ..]) |b| try std.testing.expect(!std.ascii.eqlIgnoreCase(a, b));
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "REVIEW-BUG folders atomicWrite broadens existing 0600 file to 0644" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(path);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "old\n" });
    try tmp.dir.setFilePermissions(
        std.testing.io,
        "sbxenv.yaml",
        std.Io.File.Permissions.fromMode(0o600),
        .{ .follow_symlinks = true },
    );
    const old_umask = std.c.umask(0o022);
    defer _ = std.c.umask(old_umask);
    try atomicWrite(std.testing.io, allocator, path, "new\n", .{});
    const st = try tmp.dir.statFile(std.testing.io, "sbxenv.yaml", .{});
    try std.testing.expectEqual(@as(u32, 0o600), @as(u32, st.permissions.toMode() & 0o777));
}

test "REVIEW-BUG folders importSandboxPolicies imports non-editable rules" {
    const allocator = std.testing.allocator;
    const json =
        \\{"rules":[{"id":"locked","decision":"allow","resource_type":"network","resources":["locked.example.com"],"scope":"sandbox:claude-api","applies_to":"sandbox:claude-api","status":"active","editable":false,"sandbox_id":"claude-api"}]}
    ;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .policy_ls_json = json });
    var imported = try importSandboxPolicies(allocator, fake.asBackend(), "claude-api");
    defer imported.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), imported.allow.len);
}
