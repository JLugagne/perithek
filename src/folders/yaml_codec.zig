const std = @import("std");
const security = @import("security");
const c = @import("yaml_c");

/// Explicit domain error set for sbxenv YAML parsing, validation, and serialization.
pub const Error = error{
    OutOfMemory,
    MalformedYaml,
    InvalidTemplateHeader,
    InvalidWorkspaceMount,
    InvalidSecret,
    InvalidSandboxOptions,
    InvalidPort,
    InvalidKit,
    InvalidMcpServer,
    SerializationFailed,
};

/// Scalar presentation style preserved across parse/serialize round-trips.
pub const ScalarStyle = enum {
    plain,
    single_quoted,
    double_quoted,
    literal,
    folded,
};

/// Sequence/mapping presentation style preserved across round-trips.
pub const CollectionStyle = enum {
    block,
    flow,
};

/// Scalar AST node carrying its raw text, YAML tag, and presentation style.
pub const Scalar = struct {
    text: []u8,
    tag: [:0]u8,
    style: ScalarStyle = .plain,
};

/// Sequence AST node preserving item order and tag/style.
pub const Sequence = struct {
    tag: [:0]u8,
    style: CollectionStyle = .block,
    items: std.ArrayList(Value) = .empty,
};

/// Ordered key/value pair in a YAML mapping.
pub const Pair = struct {
    key: Value,
    value: Value,
};

/// Mapping AST node preserving insertion order and tag/style.
pub const Mapping = struct {
    tag: [:0]u8,
    style: CollectionStyle = .block,
    pairs: std.ArrayList(Pair) = .empty,
};

/// Generic YAML AST value used for lossless round-trips of unrelated sections.
pub const Value = union(enum) {
    scalar: Scalar,
    sequence: Sequence,
    mapping: Mapping,

    /// Frees the value and all nested nodes.
    pub fn deinit(self: *Value, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .scalar => |*s| {
                allocator.free(s.text);
                allocator.free(s.tag);
            },
            .sequence => |*seq| {
                for (seq.items.items) |*item| item.deinit(allocator);
                seq.items.deinit(allocator);
                allocator.free(seq.tag);
            },
            .mapping => |*map| {
                for (map.pairs.items) |*pair| {
                    pair.key.deinit(allocator);
                    pair.value.deinit(allocator);
                }
                map.pairs.deinit(allocator);
                allocator.free(map.tag);
            },
        }
        self.* = undefined;
    }
};

/// Owned command secret declaration parsed from `secrets.<service>`.
pub const CommandSecret = struct {
    service: []u8,
    command: []u8,
    refresh: ?[]u8 = null,

    /// Frees the command secret's owned strings.
    pub fn deinit(self: *CommandSecret, allocator: std.mem.Allocator) void {
        allocator.free(self.service);
        allocator.free(self.command);
        if (self.refresh) |value| allocator.free(value);
        self.* = undefined;
    }
};

/// Owned workspace mount parsed from `additionalWorkspaces`.
pub const Mount = struct {
    path: []u8,
    target: ?[]u8 = null,
    read_only: bool = false,

    /// Frees the mount's owned strings.
    pub fn deinit(self: *Mount, allocator: std.mem.Allocator) void {
        allocator.free(self.path);
        if (self.target) |t| allocator.free(t);
        self.* = undefined;
    }
};

/// Owned structured `sandboxOptions` view for supported scalar keys.
pub const SandboxOptions = struct {
    cpus: ?[]u8 = null,
    memory: ?[]u8 = null,
    skills: ?[]u8 = null,
    profile: ?[]u8 = null,
    pull_policy: ?[]u8 = null,
    template: ?[]u8 = null,
    fuse: ?[]u8 = null,
    gpu: ?[]u8 = null,
    display: ?[]u8 = null,

    pub fn deinit(self: *SandboxOptions, allocator: std.mem.Allocator) void {
        if (self.cpus) |v| allocator.free(v);
        if (self.memory) |v| allocator.free(v);
        if (self.skills) |v| allocator.free(v);
        if (self.profile) |v| allocator.free(v);
        if (self.pull_policy) |v| allocator.free(v);
        if (self.template) |v| allocator.free(v);
        if (self.fuse) |v| allocator.free(v);
        if (self.gpu) |v| allocator.free(v);
        if (self.display) |v| allocator.free(v);
        self.* = .{};
    }
};

/// Owned `env` key/value entry.
pub const EnvEntry = struct {
    key: []u8,
    value: []u8,

    pub fn deinit(self: *EnvEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.key);
        allocator.free(self.value);
        self.* = undefined;
    }
};

/// Owned `ports[]` mapping in verified `sbx v0.54.1` schema.
pub const PortMapping = struct {
    sandbox: []u8,
    host: ?[]u8 = null,
    host_ip: ?[]u8 = null,
    protocol: ?[]u8 = null,

    pub fn deinit(self: *PortMapping, allocator: std.mem.Allocator) void {
        allocator.free(self.sandbox);
        if (self.host) |v| allocator.free(v);
        if (self.host_ip) |v| allocator.free(v);
        if (self.protocol) |v| allocator.free(v);
        self.* = undefined;
    }
};

/// Owned `kits[]` entry (string shorthand or `{ source, args? }` mapping).
pub const Kit = struct {
    source: []u8,
    args: ?Value = null,

    pub fn deinit(self: *Kit, allocator: std.mem.Allocator) void {
        allocator.free(self.source);
        if (self.args) |*value| value.deinit(allocator);
        self.* = undefined;
    }
};

/// Secret declaration kind persisted in `sbxenv.yaml`.
pub const SecretKind = enum { command, ref };

/// Owned command or ref secret declaration (`secrets.<service>`).
pub const SecretDeclaration = struct {
    service: []u8,
    kind: SecretKind,
    value: []u8,
    refresh: ?[]u8 = null,

    pub fn deinit(self: *SecretDeclaration, allocator: std.mem.Allocator) void {
        allocator.free(self.service);
        allocator.free(self.value);
        if (self.refresh) |v| allocator.free(v);
        self.* = undefined;
    }
};

/// Owned `mcp.servers[]` entry in verified `sbx v0.54.1` schema.
pub const McpServer = struct {
    name: []u8,
    command: ?[]u8 = null,
    args: ?Value = null,
    url: ?[]u8 = null,

    pub fn deinit(self: *McpServer, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        if (self.command) |v| allocator.free(v);
        if (self.args) |*value| value.deinit(allocator);
        if (self.url) |v| allocator.free(v);
        self.* = undefined;
    }
};

const default_scalar_tag = "tag:yaml.org,2002:str";
const default_sequence_tag = "tag:yaml.org,2002:seq";
const default_mapping_tag = "tag:yaml.org,2002:map";
const template_header_prefix = "# perithek-template:";
const max_ast_depth: usize = 128;
const max_ast_nodes: usize = 65536;
const yaml_memory_error: c.yaml_error_type_t = @intCast(c.YAML_MEMORY_ERROR);
const yaml_scalar_node: c.yaml_node_type_t = @intCast(c.YAML_SCALAR_NODE);
const yaml_sequence_node: c.yaml_node_type_t = @intCast(c.YAML_SEQUENCE_NODE);
const yaml_mapping_node: c.yaml_node_type_t = @intCast(c.YAML_MAPPING_NODE);

/// Parsed sbxenv YAML document with optional template header and AST root.
pub const Document = struct {
    template: ?[]u8 = null,
    root: Value,

    /// Creates an empty mapping document.
    pub fn initEmpty(allocator: std.mem.Allocator) Error!Document {
        return .{ .root = try newMapping(allocator) };
    }

    /// Parses YAML text, extracts a validated template header, and builds a lossless AST.
    /// @implements(FLD-STR-001#5de09ca8)
    /// @implements(FLD-STR-001.I2#ddf5179e)
    /// @implements(FLD-STR-001.I3#4a010857)
    /// @implements(FLD-STR-001.I5#a175150d)
    /// @implements(FLD-STR-001.I6#64748f7d)
    /// @implements(FLD-STR-001.E2#a60cce5d)
    pub fn parse(allocator: std.mem.Allocator, text: []const u8) Error!Document {
        var header = try extractTemplateHeader(allocator, text);
        errdefer if (header) |h| allocator.free(h);

        var parser: c.yaml_parser_t = undefined;
        if (c.yaml_parser_initialize(&parser) == 0) return error.OutOfMemory;
        defer c.yaml_parser_delete(&parser);

        const input_ptr: [*c]const c.yaml_char_t = if (text.len == 0) "" else text.ptr;
        c.yaml_parser_set_input_string(&parser, input_ptr, text.len);

        var yaml_doc: c.yaml_document_t = undefined;
        if (c.yaml_parser_load(&parser, &yaml_doc) == 0) {
            if (parser.@"error" == yaml_memory_error) return error.OutOfMemory;
            return error.MalformedYaml;
        }
        defer c.yaml_document_delete(&yaml_doc);

        var extra_doc: c.yaml_document_t = undefined;
        if (c.yaml_parser_load(&parser, &extra_doc) == 0) {
            if (parser.@"error" == yaml_memory_error) return error.OutOfMemory;
            return error.MalformedYaml;
        }
        defer c.yaml_document_delete(&extra_doc);
        if (c.yaml_document_get_root_node(&extra_doc) != null) return error.MalformedYaml;

        const root_node = c.yaml_document_get_root_node(&yaml_doc);
        var root: Value = if (root_node == null)
            try newMapping(allocator)
        else blk: {
            var node_count: usize = 0;
            break :blk try convertNode(allocator, &yaml_doc, 1, 0, &node_count);
        };
        errdefer root.deinit(allocator);

        switch (root) {
            .mapping => {},
            else => return error.MalformedYaml,
        }

        try validateParsedWorkspaceMounts(allocator, &root);

        const document = Document{ .template = header, .root = root };
        header = null;
        return document;
    }

    /// Frees all owned memory.
    pub fn deinit(self: *Document, allocator: std.mem.Allocator) void {
        if (self.template) |t| allocator.free(t);
        self.root.deinit(allocator);
        self.* = undefined;
    }

    /// Serializes the document (including template header when present) to YAML bytes.
    /// @implements(FLD-STR-001.I2#ddf5179e)
    /// @implements(FLD-STR-001.I3#4a010857)
    /// @implements(FLD-STR-001.I5#a175150d)
    /// @implements(FLD-STR-001.I6#64748f7d)
    pub fn serialize(self: *const Document, allocator: std.mem.Allocator) Error![]u8 {
        // @implements(FLD-STR-001.I8#cef71b7e)
        var root_copy = try cloneValue(allocator, &self.root);
        defer root_copy.deinit(allocator);
        try scrubValueSecrets(allocator, &root_copy);
        try normalizeWorkspacesInRoot(allocator, &root_copy);
        try enforceWritableEnvFilesFalse(allocator, &root_copy);
        try validateSandboxOptionsRoot(allocator, &root_copy);
        try normalizePortsInRoot(allocator, &root_copy);
        try normalizeKitsInRoot(allocator, &root_copy);
        try normalizeMcpInRoot(allocator, &root_copy);

        const body = try emitValueBytes(allocator, &root_copy);
        if (self.template) |tpl| {
            defer allocator.free(body);
            const header = try std.fmt.allocPrint(allocator, "{s} {s}\n", .{ template_header_prefix, tpl });
            defer allocator.free(header);
            const out = allocator.alloc(u8, header.len + body.len) catch return error.OutOfMemory;
            @memcpy(out[0..header.len], header);
            @memcpy(out[header.len..], body);
            return out;
        }
        return body;
    }

    /// Returns the declared agent scalar when present.
    pub fn agent(self: *const Document) ?[]const u8 {
        return self.scalarField("agent");
    }

    /// Returns the declared name scalar when present.
    pub fn name(self: *const Document) ?[]const u8 {
        return self.scalarField("name");
    }

    /// Returns the primary workspace path (string form or object `.path`).
    pub fn primaryWorkspace(self: *const Document) ?[]const u8 {
        const ws = self.rootGet("workspace") orelse return null;
        switch (ws.*) {
            .scalar => |s| return s.text,
            .mapping => {
                const path_value = mappingGetConst(&ws.mapping, "path") orelse return null;
                return switch (path_value.*) {
                    .scalar => |s| s.text,
                    else => null,
                };
            },
            else => return null,
        }
    }

    /// Returns the validated template filename when present.
    pub fn templateFilename(self: *const Document) ?[]const u8 {
        return self.template;
    }

    /// Parses all `additionalWorkspaces` entries (string shorthand and mappings).
    /// @implements(FLD-STR-001.I2#ddf5179e)
    pub fn additionalWorkspaces(self: *const Document, allocator: std.mem.Allocator) Error![]Mount {
        const value = self.rootGet("additionalWorkspaces") orelse return allocator.alloc(Mount, 0) catch return error.OutOfMemory;
        var mounts: std.ArrayList(Mount) = .empty;
        errdefer {
            for (mounts.items) |*m| m.deinit(allocator);
            mounts.deinit(allocator);
        }
        try parseMountsInto(allocator, value, &mounts);
        return mounts.toOwnedSlice(allocator) catch return error.OutOfMemory;
    }

    /// Sets `agent` only when absent or empty.
    pub fn setAgentIfMissing(self: *Document, allocator: std.mem.Allocator, value: []const u8) Error!void {
        try self.setScalarStringIfMissing(allocator, "agent", value);
    }

    /// Sets `name` only when absent or empty.
    pub fn setNameIfMissing(self: *Document, allocator: std.mem.Allocator, value: []const u8) Error!void {
        try self.setScalarStringIfMissing(allocator, "name", value);
    }

    /// Sets `schemaVersion: 1` only when absent.
    pub fn setSchemaVersionIfMissing(self: *Document, allocator: std.mem.Allocator) Error!void {
        const map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        if (mappingGetConst(map, "schemaVersion") != null) return;
        try mappingSetOwned(allocator, map, "schemaVersion", try newPlainScalar(allocator, "1"));
    }

    /// Unconditionally sets `schemaVersion` to the given scalar value.
    pub fn setSchemaVersion(self: *Document, allocator: std.mem.Allocator, value: []const u8) Error!void {
        const map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        try mappingSetOwned(allocator, map, "schemaVersion", try newPlainScalar(allocator, value));
    }

    /// Unconditionally replaces the `agent` scalar with a string value.
    pub fn setAgent(self: *Document, allocator: std.mem.Allocator, value: []const u8) Error!void {
        const map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        try mappingSetOwned(allocator, map, "agent", try newStringScalar(allocator, value));
    }

    /// Unconditionally replaces the `name` scalar with a string value.
    pub fn setName(self: *Document, allocator: std.mem.Allocator, value: []const u8) Error!void {
        const map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        try mappingSetOwned(allocator, map, "name", try newStringScalar(allocator, value));
    }

    /// Unconditionally replaces the primary `workspace` with a string scalar.
    pub fn setWorkspace(self: *Document, allocator: std.mem.Allocator, value: []const u8) Error!void {
        const map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        try mappingSetOwned(allocator, map, "workspace", try newStringScalar(allocator, value));
    }

    /// Removes any `# perithek-template:` header from this document.
    pub fn clearTemplate(self: *Document, allocator: std.mem.Allocator) void {
        if (self.template) |old| allocator.free(old);
        self.template = null;
    }

    /// Sets default `workspace` only when absent.
    pub fn setWorkspaceIfMissing(self: *Document, allocator: std.mem.Allocator, path: []const u8) Error!void {
        const map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        if (mappingGetConst(map, "workspace") != null) return;
        try mappingSetOwned(allocator, map, "workspace", try newStringScalar(allocator, path));
    }

    /// Sets or updates the template header filename.
    pub fn setTemplate(self: *Document, allocator: std.mem.Allocator, filename: []const u8) Error!void {
        try validateTemplateFilename(filename);
        const copy = allocator.dupe(u8, filename) catch return error.OutOfMemory;
        if (self.template) |old| allocator.free(old);
        self.template = copy;
    }

    /// Adds mounts, deduplicates, and serializes all entries as YAML mappings.
    /// @implements(FLD-STR-001.I2#ddf5179e)
    /// @implements(FLD-STR-001.I5#a175150d)
    pub fn addWorkspaces(self: *Document, allocator: std.mem.Allocator, mounts: []const Mount) Error!void {
        const map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        const existing_value = mappingGetConst(map, "additionalWorkspaces");
        var combined: std.ArrayList(Mount) = .empty;
        defer {
            for (combined.items) |*m| m.deinit(allocator);
            combined.deinit(allocator);
        }
        if (existing_value) |value| {
            try parseMountsInto(allocator, value, &combined);
        } else if (mounts.len == 0) {
            return;
        }
        for (mounts) |m| {
            if (!containsMount(&combined, m)) {
                const copy = try cloneMount(allocator, m);
                combined.append(allocator, copy) catch |err| {
                    var tmp = copy;
                    tmp.deinit(allocator);
                    return err;
                };
            }
        }
        const seq_value = try buildWorkspacesSequence(allocator, combined.items);
        try mappingSetOwned(allocator, map, "additionalWorkspaces", seq_value);
    }

    /// Writes a command secret under `secrets.<service>`, clearing ref/value/env/file.
    /// @implements(FLD-STR-001.I3#4a010857)
    pub fn upsertCommandSecret(
        self: *Document,
        allocator: std.mem.Allocator,
        service: []const u8,
        command: []const u8,
        refresh: ?[]const u8,
    ) Error!void {
        security.input.validateServiceName(service) catch return error.InvalidSecret;
        if (command.len == 0 or containsControlChars(command)) return error.InvalidSecret;
        if (refresh) |r| {
            if (containsControlChars(r)) return error.InvalidSecret;
        }
        const root_map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        const secrets_map = try ensureMappingKey(allocator, root_map, "secrets");
        const service_map = try ensureMappingKey(allocator, secrets_map, service);

        _ = mappingRemove(allocator, service_map, "ref");
        _ = mappingRemove(allocator, service_map, "value");
        _ = mappingRemove(allocator, service_map, "env");
        _ = mappingRemove(allocator, service_map, "file");
        _ = mappingRemove(allocator, service_map, "refresh");

        try mappingSetOwned(allocator, service_map, "command", try newStringScalar(allocator, command));
        if (refresh) |r| {
            if (r.len > 0) {
                try mappingSetOwned(allocator, service_map, "refresh", try newStringScalar(allocator, r));
            }
        }
    }

    /// Returns whether local `secrets.<service>` is declared in this document.
    pub fn hasSecret(self: *const Document, service: []const u8) bool {
        const secrets_value = self.rootGet("secrets") orelse return false;
        const secrets_map = asMappingConst(secrets_value) orelse return false;
        return mappingGetConst(secrets_map, service) != null;
    }

    /// Removes local `secrets.<service>` and drops an empty `secrets` mapping.
    pub fn removeSecret(self: *Document, allocator: std.mem.Allocator, service: []const u8) Error!bool {
        const root_map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        const secrets_value = mappingGetMut(root_map, "secrets") orelse return false;
        const secrets_map = asMappingMut(secrets_value) orelse return false;
        const removed = mappingRemove(allocator, secrets_map, service);
        if (removed and secrets_map.pairs.items.len == 0) {
            _ = mappingRemove(allocator, root_map, "secrets");
        }
        return removed;
    }

    /// Lists command secret declarations from `secrets.<service>` in order.
    pub fn listCommandSecrets(self: *const Document, allocator: std.mem.Allocator) Error![]CommandSecret {
        const secrets_value = self.rootGet("secrets") orelse return allocator.alloc(CommandSecret, 0) catch return error.OutOfMemory;
        const secrets_map = asMappingConst(secrets_value) orelse return allocator.alloc(CommandSecret, 0) catch return error.OutOfMemory;
        var result: std.ArrayList(CommandSecret) = .empty;
        errdefer {
            for (result.items) |*item| item.deinit(allocator);
            result.deinit(allocator);
        }
        for (secrets_map.pairs.items) |*pair| {
            const service = switch (pair.key) {
                .scalar => |s| s.text,
                else => continue,
            };
            const service_map = asMappingConst(&pair.value) orelse continue;
            const command_value = mappingGetConst(service_map, "command") orelse continue;
            const command = switch (command_value.*) {
                .scalar => |s| s.text,
                else => continue,
            };
            if (command.len == 0) continue;
            var refresh: ?[]u8 = null;
            if (mappingGetConst(service_map, "refresh")) |refresh_value| {
                switch (refresh_value.*) {
                    .scalar => |s| {
                        if (s.text.len > 0) refresh = allocator.dupe(u8, s.text) catch return error.OutOfMemory;
                    },
                    else => {},
                }
            }
            errdefer if (refresh) |r| allocator.free(r);
            const service_copy = allocator.dupe(u8, service) catch return error.OutOfMemory;
            errdefer allocator.free(service_copy);
            const command_copy = allocator.dupe(u8, command) catch return error.OutOfMemory;
            errdefer allocator.free(command_copy);
            result.append(allocator, .{
                .service = service_copy,
                .command = command_copy,
                .refresh = refresh,
            }) catch return error.OutOfMemory;
        }
        return result.toOwnedSlice(allocator) catch return error.OutOfMemory;
    }

    /// Enforces `sandboxOptions.writableEnvFiles: false`, preserving sibling keys.
    /// @implements(FLD-STR-001.I6#64748f7d)
    pub fn setWritableEnvFilesFalse(self: *Document, allocator: std.mem.Allocator) Error!void {
        const root_map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        const sandbox_options = try ensureMappingKey(allocator, root_map, "sandboxOptions");
        try mappingSetOwned(allocator, sandbox_options, "writableEnvFiles", try newPlainScalar(allocator, "false"));
    }

    /// Removes static secret `value` keys under `secrets.<service>`.
    /// @implements(FLD-STR-001.I3#4a010857)
    pub fn scrubStaticSecretValues(self: *Document, allocator: std.mem.Allocator) Error!void {
        try scrubValueSecrets(allocator, &self.root);
    }

    /// Deep-merges `overlay` onto this document (overlay wins; mappings merge recursively).
    /// @implements(FLD-STR-001.I5#a175150d)
    pub fn mergeOverlay(self: *Document, allocator: std.mem.Allocator, overlay: *const Document) Error!void {
        const base_map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        const overlay_map = asMappingConst(&overlay.root) orelse return error.MalformedYaml;
        const base_ws_idx = mappingIndexConst(base_map, "additionalWorkspaces");
        const overlay_ws = mappingGetConst(overlay_map, "additionalWorkspaces");
        if (base_ws_idx != null and overlay_ws != null and
            base_map.pairs.items[base_ws_idx.?].value == .sequence and
            overlay_ws.?.* == .sequence)
        {
            var merged = try mergeWorkspaceSequences(
                allocator,
                &base_map.pairs.items[base_ws_idx.?].value,
                overlay_ws.?,
            );
            errdefer merged.deinit(allocator);
            try mergeMappingImpl(allocator, base_map, overlay_map, "additionalWorkspaces");
            base_map.pairs.items[base_ws_idx.?].value.deinit(allocator);
            base_map.pairs.items[base_ws_idx.?].value = merged;
        } else {
            try mergeMapping(allocator, base_map, overlay_map);
        }
        if (self.template == null and overlay.template != null) {
            const copy = allocator.dupe(u8, overlay.template.?) catch return error.OutOfMemory;
            self.template = copy;
        }
    }

    /// Returns whether object-form `workspace.clone` is true.
    pub fn workspaceClone(self: *const Document) bool {
        const ws = self.rootGet("workspace") orelse return false;
        switch (ws.*) {
            .mapping => |*map| {
                const clone_value = mappingGetConst(map, "clone") orelse return false;
                return switch (clone_value.*) {
                    .scalar => |s| std.ascii.eqlIgnoreCase(s.text, "true"),
                    else => false,
                };
            },
            else => return false,
        }
    }

    /// Writes object-form `workspace: { path, clone }`.
    pub fn setWorkspaceObject(self: *Document, allocator: std.mem.Allocator, path: []const u8, clone: bool) Error!void {
        const map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        var item = try newMapping(allocator);
        var item_owned = true;
        defer if (item_owned) item.deinit(allocator);
        try mappingSetOwned(allocator, &item.mapping, "path", try newStringScalar(allocator, path));
        try mappingSetOwned(allocator, &item.mapping, "clone", try newPlainScalar(allocator, if (clone) "true" else "false"));
        item_owned = false;
        try mappingSetOwned(allocator, map, "workspace", item);
    }

    /// Reads the structured `sandboxOptions` scalar keys.
    pub fn sandboxOptions(self: *const Document, allocator: std.mem.Allocator) Error!SandboxOptions {
        const value = self.rootGet("sandboxOptions") orelse return .{};
        const map = asMappingConst(value) orelse return error.InvalidSandboxOptions;
        var options = SandboxOptions{};
        errdefer options.deinit(allocator);
        for (map.pairs.items) |*pair| {
            const key = switch (pair.key) {
                .scalar => |s| s.text,
                else => return error.InvalidSandboxOptions,
            };
            const kind = sandboxOptionKind(key) orelse return error.InvalidSandboxOptions;
            const scalar = switch (pair.value) {
                .scalar => |s| s,
                else => return error.InvalidSandboxOptions,
            };
            switch (kind) {
                .integer => {
                    if (scalar.style != .plain) return error.InvalidSandboxOptions;
                    try validatePositiveInteger(scalar.text);
                },
                .boolean => {
                    if (scalar.style != .plain) return error.InvalidSandboxOptions;
                    if (!isValidBooleanText(scalar.text)) return error.InvalidSandboxOptions;
                },
                .string => {
                    if (containsControlChars(scalar.text)) return error.InvalidSandboxOptions;
                },
            }
            if (std.mem.eql(u8, key, "cpus")) {
                options.cpus = allocator.dupe(u8, scalar.text) catch return error.OutOfMemory;
            } else if (std.mem.eql(u8, key, "memory")) {
                options.memory = allocator.dupe(u8, scalar.text) catch return error.OutOfMemory;
            } else if (std.mem.eql(u8, key, "skills")) {
                options.skills = allocator.dupe(u8, scalar.text) catch return error.OutOfMemory;
            } else if (std.mem.eql(u8, key, "profile")) {
                options.profile = allocator.dupe(u8, scalar.text) catch return error.OutOfMemory;
            } else if (std.mem.eql(u8, key, "pullPolicy")) {
                options.pull_policy = allocator.dupe(u8, scalar.text) catch return error.OutOfMemory;
            } else if (std.mem.eql(u8, key, "template")) {
                options.template = allocator.dupe(u8, scalar.text) catch return error.OutOfMemory;
            } else if (std.mem.eql(u8, key, "fuse")) {
                options.fuse = allocator.dupe(u8, scalar.text) catch return error.OutOfMemory;
            } else if (std.mem.eql(u8, key, "gpu")) {
                options.gpu = allocator.dupe(u8, scalar.text) catch return error.OutOfMemory;
            } else if (std.mem.eql(u8, key, "display")) {
                options.display = allocator.dupe(u8, scalar.text) catch return error.OutOfMemory;
            }
        }
        return options;
    }

    /// Sets one valid scalar `sandboxOptions` key, never enabling writable env files.
    pub fn setSandboxOption(self: *Document, allocator: std.mem.Allocator, key: []const u8, value: []const u8) Error!void {
        const kind = sandboxOptionKind(key) orelse return error.InvalidSandboxOptions;
        if (!std.mem.eql(u8, key, "writableEnvFiles")) {
            switch (kind) {
                .integer => try validatePositiveInteger(value),
                .boolean => if (!isValidBooleanText(value)) return error.InvalidSandboxOptions,
                .string => if (containsControlChars(value)) return error.InvalidSandboxOptions,
            }
        }
        const root_map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        const options_map = try ensureMappingKey(allocator, root_map, "sandboxOptions");
        if (std.mem.eql(u8, key, "writableEnvFiles")) {
            try mappingSetOwned(allocator, options_map, key, try newPlainScalar(allocator, "false"));
            return;
        }
        switch (kind) {
            .integer, .boolean => try mappingSetOwned(allocator, options_map, key, try newPlainScalar(allocator, value)),
            .string => try mappingSetOwned(allocator, options_map, key, try newStringScalar(allocator, value)),
        }
    }

    /// Reads `env` key/value string pairs in source order.
    pub fn envEntries(self: *const Document, allocator: std.mem.Allocator) Error![]EnvEntry {
        const value = self.rootGet("env") orelse return allocator.alloc(EnvEntry, 0) catch return error.OutOfMemory;
        const map = asMappingConst(value) orelse return error.MalformedYaml;
        var out: std.ArrayList(EnvEntry) = .empty;
        errdefer {
            for (out.items) |*entry| entry.deinit(allocator);
            out.deinit(allocator);
        }
        for (map.pairs.items) |*pair| {
            const key = switch (pair.key) {
                .scalar => |s| s.text,
                else => return error.MalformedYaml,
            };
            const text = switch (pair.value) {
                .scalar => |s| s.text,
                else => return error.MalformedYaml,
            };
            const key_copy = allocator.dupe(u8, key) catch return error.OutOfMemory;
            errdefer allocator.free(key_copy);
            const value_copy = allocator.dupe(u8, text) catch return error.OutOfMemory;
            errdefer allocator.free(value_copy);
            out.append(allocator, .{ .key = key_copy, .value = value_copy }) catch return error.OutOfMemory;
        }
        return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
    }

    /// Sets or replaces one `env` string variable.
    pub fn setEnvVar(self: *Document, allocator: std.mem.Allocator, key: []const u8, value: []const u8) Error!void {
        if (key.len == 0 or containsControlChars(key) or std.mem.indexOfScalar(u8, key, '=') != null) return error.MalformedYaml;
        if (containsControlChars(value)) return error.MalformedYaml;
        const root_map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        const env_map = try ensureMappingKey(allocator, root_map, "env");
        try mappingSetOwned(allocator, env_map, key, try newStringScalar(allocator, value));
    }

    /// Parses `ports` (mappings or legacy `HOST:SANDBOX` shorthand) into strict mappings.
    /// @implements(FLD-STR-001.I8#cef71b7e)
    pub fn ports(self: *const Document, allocator: std.mem.Allocator) Error![]PortMapping {
        const value = self.rootGet("ports") orelse return allocator.alloc(PortMapping, 0) catch return error.OutOfMemory;
        const seq = switch (value.*) {
            .sequence => |*s| s,
            else => return error.InvalidPort,
        };
        var out: std.ArrayList(PortMapping) = .empty;
        errdefer {
            for (out.items) |*port| port.deinit(allocator);
            out.deinit(allocator);
        }
        for (seq.items.items) |*item| {
            var port = try parsePortEntry(allocator, item);
            out.append(allocator, port) catch {
                port.deinit(allocator);
                return error.OutOfMemory;
            };
        }
        return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
    }

    /// Replaces `ports` with strict mapping entries.
    pub fn setPorts(self: *Document, allocator: std.mem.Allocator, port_list: []const PortMapping) Error!void {
        const map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        var seq_value = try newSequence(allocator);
        var seq_owned = true;
        defer if (seq_owned) seq_value.deinit(allocator);
        for (port_list) |port| {
            var item = try buildPortValue(allocator, port);
            seq_value.sequence.items.append(allocator, item) catch {
                item.deinit(allocator);
                return error.OutOfMemory;
            };
        }
        seq_owned = false;
        try mappingSetOwned(allocator, map, "ports", seq_value);
    }

    /// Parses `kits` string or `{ source, args? }` entries.
    /// @implements(FLD-STR-001.I8#cef71b7e)
    pub fn kits(self: *const Document, allocator: std.mem.Allocator) Error![]Kit {
        const value = self.rootGet("kits") orelse return allocator.alloc(Kit, 0) catch return error.OutOfMemory;
        const seq = switch (value.*) {
            .sequence => |*s| s,
            else => return error.InvalidKit,
        };
        var out: std.ArrayList(Kit) = .empty;
        errdefer {
            for (out.items) |*kit| kit.deinit(allocator);
            out.deinit(allocator);
        }
        for (seq.items.items) |*item| {
            var kit = try parseKitEntry(allocator, item);
            out.append(allocator, kit) catch {
                kit.deinit(allocator);
                return error.OutOfMemory;
            };
        }
        return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
    }

    /// Replaces `kits` with validated string and mapping entries.
    pub fn setKits(self: *Document, allocator: std.mem.Allocator, kit_list: []const Kit) Error!void {
        const map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        var seq_value = try newSequence(allocator);
        var seq_owned = true;
        defer if (seq_owned) seq_value.deinit(allocator);
        for (kit_list) |kit| {
            var item = try buildKitValue(allocator, kit);
            seq_value.sequence.items.append(allocator, item) catch {
                item.deinit(allocator);
                return error.OutOfMemory;
            };
        }
        seq_owned = false;
        try mappingSetOwned(allocator, map, "kits", seq_value);
    }

    /// Lists command and ref secret declarations under `secrets.<service>`.
    pub fn listSecretDeclarations(self: *const Document, allocator: std.mem.Allocator) Error![]SecretDeclaration {
        const value = self.rootGet("secrets") orelse return allocator.alloc(SecretDeclaration, 0) catch return error.OutOfMemory;
        const map = asMappingConst(value) orelse return error.MalformedYaml;
        var out: std.ArrayList(SecretDeclaration) = .empty;
        errdefer {
            for (out.items) |*decl| decl.deinit(allocator);
            out.deinit(allocator);
        }
        for (map.pairs.items) |*pair| {
            const service = switch (pair.key) {
                .scalar => |s| s.text,
                else => continue,
            };
            const service_map = asMappingConst(&pair.value) orelse continue;
            var kind: SecretKind = undefined;
            var source_text: []const u8 = undefined;
            if (mappingGetConst(service_map, "command")) |command_value| {
                source_text = switch (command_value.*) {
                    .scalar => |s| s.text,
                    else => continue,
                };
                kind = .command;
            } else if (mappingGetConst(service_map, "ref")) |ref_value| {
                source_text = switch (ref_value.*) {
                    .scalar => |s| s.text,
                    else => continue,
                };
                kind = .ref;
            } else continue;
            if (source_text.len == 0) continue;
            var refresh: ?[]u8 = null;
            if (mappingGetConst(service_map, "refresh")) |refresh_value| {
                switch (refresh_value.*) {
                    .scalar => |s| {
                        if (s.text.len > 0) refresh = allocator.dupe(u8, s.text) catch return error.OutOfMemory;
                    },
                    else => {},
                }
            }
            errdefer if (refresh) |r| allocator.free(r);
            const service_copy = allocator.dupe(u8, service) catch return error.OutOfMemory;
            errdefer allocator.free(service_copy);
            const source_copy = allocator.dupe(u8, source_text) catch return error.OutOfMemory;
            errdefer allocator.free(source_copy);
            out.append(allocator, .{
                .service = service_copy,
                .kind = kind,
                .value = source_copy,
                .refresh = refresh,
            }) catch return error.OutOfMemory;
        }
        return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
    }

    /// Writes a `ref` secret, clearing command/refresh and static source keys.
    /// @implements(FLD-STR-001.I3#4a010857)
    pub fn upsertRefSecret(self: *Document, allocator: std.mem.Allocator, service: []const u8, ref: []const u8) Error!void {
        security.input.validateServiceName(service) catch return error.InvalidSecret;
        if (ref.len == 0 or containsControlChars(ref)) return error.InvalidSecret;
        const root_map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        const secrets_map = try ensureMappingKey(allocator, root_map, "secrets");
        const service_map = try ensureMappingKey(allocator, secrets_map, service);
        _ = mappingRemove(allocator, service_map, "command");
        _ = mappingRemove(allocator, service_map, "refresh");
        _ = mappingRemove(allocator, service_map, "value");
        _ = mappingRemove(allocator, service_map, "env");
        _ = mappingRemove(allocator, service_map, "file");
        try mappingSetOwned(allocator, service_map, "ref", try newStringScalar(allocator, ref));
    }

    /// Parses `mcp.servers` sequence (or legacy name-keyed mapping) into DTOs.
    /// @implements(FLD-STR-001.I8#cef71b7e)
    pub fn mcpServers(self: *const Document, allocator: std.mem.Allocator) Error![]McpServer {
        const mcp_value = self.rootGet("mcp") orelse return allocator.alloc(McpServer, 0) catch return error.OutOfMemory;
        const mcp_map = asMappingConst(mcp_value) orelse return error.InvalidMcpServer;
        const servers_value = mappingGetConst(mcp_map, "servers") orelse return allocator.alloc(McpServer, 0) catch return error.OutOfMemory;
        return parseMcpServersValue(allocator, servers_value);
    }

    /// Replaces `mcp.servers` with a strict `{ name, command?, args?, url? }` sequence.
    pub fn setMcpServers(self: *Document, allocator: std.mem.Allocator, servers: []const McpServer) Error!void {
        const root_map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        const mcp_map = try ensureMappingKey(allocator, root_map, "mcp");
        var seq_value = try newSequence(allocator);
        var seq_owned = true;
        defer if (seq_owned) seq_value.deinit(allocator);
        for (servers) |server| {
            var item = try buildMcpServerValue(allocator, server);
            seq_value.sequence.items.append(allocator, item) catch {
                item.deinit(allocator);
                return error.OutOfMemory;
            };
        }
        seq_owned = false;
        try mappingSetOwned(allocator, mcp_map, "servers", seq_value);
    }

    fn rootGet(self: *const Document, key: []const u8) ?*const Value {
        const map = asMappingConst(&self.root) orelse return null;
        return mappingGetConst(map, key);
    }

    fn scalarField(self: *const Document, key: []const u8) ?[]const u8 {
        const value = self.rootGet(key) orelse return null;
        return switch (value.*) {
            .scalar => |s| s.text,
            else => null,
        };
    }

    fn setScalarStringIfMissing(self: *Document, allocator: std.mem.Allocator, key: []const u8, value: []const u8) Error!void {
        const map = asMappingMut(&self.root) orelse return error.MalformedYaml;
        const existing = mappingGetConst(map, key);
        if (existing) |v| {
            const ok = switch (v.*) {
                .scalar => |s| s.text.len > 0,
                else => false,
            };
            if (ok) return;
        }
        try mappingSetOwned(allocator, map, key, try newStringScalar(allocator, value));
    }
};

/// Validates a bare template filename for `# perithek-template: <filename>`.
/// @implements(FLD-STR-001.I5#a175150d)
pub fn validateTemplateFilename(name: []const u8) Error!void {
    if (name.len == 0) return error.InvalidTemplateHeader;
    if (!std.unicode.utf8ValidateSlice(name)) return error.InvalidTemplateHeader;
    if (std.ascii.isWhitespace(name[0]) or std.ascii.isWhitespace(name[name.len - 1])) return error.InvalidTemplateHeader;
    if (std.mem.eql(u8, name, ".")) return error.InvalidTemplateHeader;
    if (std.mem.eql(u8, name, ".yaml") or std.mem.eql(u8, name, ".yml")) return error.InvalidTemplateHeader;
    if (name[0] == '-') return error.InvalidTemplateHeader;
    if (std.mem.indexOfScalar(u8, name, '/') != null) return error.InvalidTemplateHeader;
    if (std.mem.indexOfScalar(u8, name, '\\') != null) return error.InvalidTemplateHeader;
    if (std.mem.indexOf(u8, name, "..") != null) return error.InvalidTemplateHeader;
    if (containsControlChars(name)) return error.InvalidTemplateHeader;
}

fn containsControlChars(text: []const u8) bool {
    var i: usize = 0;
    while (i < text.len) : (i += 1) {
        const b = text[i];
        if (b < 0x20 or b == 0x7F) return true;
        if (b == 0xC2 and i + 1 < text.len) {
            const next = text[i + 1];
            if (next >= 0x80 and next <= 0x9F) return true;
        }
    }
    return false;
}

/// Serializes a standalone YAML AST value without any sbxenv normalization.
pub fn serializeValue(allocator: std.mem.Allocator, value: *const Value) Error![]u8 {
    return emitValueBytes(allocator, value);
}

fn emitValueBytes(allocator: std.mem.Allocator, value: *const Value) Error![]u8 {
    var emitter: c.yaml_emitter_t = undefined;
    if (c.yaml_emitter_initialize(&emitter) == 0) return error.OutOfMemory;
    defer c.yaml_emitter_delete(&emitter);

    var buf = EmitBuffer{ .allocator = allocator };
    errdefer buf.list.deinit(allocator);
    c.yaml_emitter_set_output(&emitter, emitWriteHandler, &buf);
    c.yaml_emitter_set_encoding(&emitter, c.YAML_UTF8_ENCODING);
    c.yaml_emitter_set_indent(&emitter, 2);
    c.yaml_emitter_set_width(&emitter, -1);
    c.yaml_emitter_set_unicode(&emitter, 1);

    var yaml_doc: c.yaml_document_t = undefined;
    if (c.yaml_document_initialize(&yaml_doc, null, null, null, 1, 1) == 0) {
        return error.OutOfMemory;
    }
    var doc_owned = true;
    defer if (doc_owned) c.yaml_document_delete(&yaml_doc);

    _ = try emitValueToDoc(&yaml_doc, value);
    if (c.yaml_emitter_open(&emitter) == 0) {
        if (buf.oom) return error.OutOfMemory;
        return error.SerializationFailed;
    }
    const dump_ok = c.yaml_emitter_dump(&emitter, &yaml_doc);
    doc_owned = false;
    if (dump_ok == 0) {
        if (buf.oom) return error.OutOfMemory;
        return error.SerializationFailed;
    }
    if (c.yaml_emitter_close(&emitter) == 0) {
        if (buf.oom) return error.OutOfMemory;
        return error.SerializationFailed;
    }
    return buf.list.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn sandboxOptionKind(key: []const u8) ?enum { integer, boolean, string } {
    if (std.mem.eql(u8, key, "cpus")) return .integer;
    if (std.mem.eql(u8, key, "memory") or std.mem.eql(u8, key, "skills") or
        std.mem.eql(u8, key, "profile") or std.mem.eql(u8, key, "pullPolicy") or
        std.mem.eql(u8, key, "template")) return .string;
    if (std.mem.eql(u8, key, "fuse") or std.mem.eql(u8, key, "gpu") or
        std.mem.eql(u8, key, "display") or std.mem.eql(u8, key, "writableEnvFiles")) return .boolean;
    return null;
}

fn isAllowedSandboxOptionKey(key: []const u8) bool {
    return sandboxOptionKind(key) != null;
}

fn validatePositiveInteger(text: []const u8) Error!void {
    if (text.len == 0) return error.InvalidSandboxOptions;
    if (text.len > 1 and text[0] == '0') return error.InvalidSandboxOptions;
    for (text) |ch| {
        if (!std.ascii.isDigit(ch)) return error.InvalidSandboxOptions;
    }
    const parsed = std.fmt.parseInt(u64, text, 10) catch return error.InvalidSandboxOptions;
    if (parsed == 0) return error.InvalidSandboxOptions;
}

fn isValidBooleanText(text: []const u8) bool {
    return std.mem.eql(u8, text, "true") or std.mem.eql(u8, text, "false");
}

fn validateSandboxOptionsRoot(allocator: std.mem.Allocator, root: *Value) Error!void {
    _ = allocator;
    const map = asMappingMut(root) orelse return error.MalformedYaml;
    const value = mappingGetMut(map, "sandboxOptions") orelse return;
    const options_map = asMappingMut(value) orelse return error.InvalidSandboxOptions;
    for (options_map.pairs.items) |*pair| {
        const key = switch (pair.key) {
            .scalar => |s| s.text,
            else => return error.InvalidSandboxOptions,
        };
        const kind = sandboxOptionKind(key) orelse return error.InvalidSandboxOptions;
        const scalar = switch (pair.value) {
            .scalar => |*s| s,
            else => return error.InvalidSandboxOptions,
        };
        switch (kind) {
            .integer => {
                try validatePositiveInteger(scalar.text);
                scalar.style = .plain;
            },
            .boolean => {
                if (!isValidBooleanText(scalar.text)) return error.InvalidSandboxOptions;
                scalar.style = .plain;
            },
            .string => {
                if (containsControlChars(scalar.text)) return error.InvalidSandboxOptions;
                scalar.style = if (lookupStringNeedsQuoting(scalar.text)) .single_quoted else .plain;
            },
        }
    }
}
fn validatePortNumber(text: []const u8) Error!void {
    if (text.len == 0) return error.InvalidPort;
    for (text) |ch| {
        if (!std.ascii.isDigit(ch)) return error.InvalidPort;
    }
    const value = std.fmt.parseInt(u16, text, 10) catch return error.InvalidPort;
    if (value == 0) return error.InvalidPort;
}

fn dupeLower(allocator: std.mem.Allocator, text: []const u8) Error![]u8 {
    const out = allocator.alloc(u8, text.len) catch return error.OutOfMemory;
    for (text, 0..) |ch, i| out[i] = std.ascii.toLower(ch);
    return out;
}

fn validateHostIpScalar(text: []const u8) Error!void {
    if (text.len == 0 or containsControlChars(text)) return error.InvalidPort;
    for (text) |ch| {
        if (ch <= 0x20 or ch == 0x7F) return error.InvalidPort;
    }
}

fn parsePortEntry(allocator: std.mem.Allocator, value: *const Value) Error!PortMapping {
    switch (value.*) {
        .scalar => |s| return parsePortShorthand(allocator, s.text),
        .mapping => |*map| {
            var sandbox_text: ?[]const u8 = null;
            var host_text: ?[]const u8 = null;
            var host_ip_text: ?[]const u8 = null;
            var protocol_text: ?[]const u8 = null;
            for (map.pairs.items) |*pair| {
                const key = switch (pair.key) {
                    .scalar => |s| s.text,
                    else => return error.InvalidPort,
                };
                const text = switch (pair.value) {
                    .scalar => |s| s.text,
                    else => return error.InvalidPort,
                };
                if (std.mem.eql(u8, key, "sandbox")) {
                    sandbox_text = text;
                } else if (std.mem.eql(u8, key, "host")) {
                    host_text = text;
                } else if (std.mem.eql(u8, key, "hostIP")) {
                    host_ip_text = text;
                } else if (std.mem.eql(u8, key, "protocol")) {
                    protocol_text = text;
                } else return error.InvalidPort;
            }
            const sandbox = sandbox_text orelse return error.InvalidPort;
            try validatePortNumber(sandbox);
            if (host_text) |host| try validatePortNumber(host);
            if (host_ip_text) |ip| try validateHostIpScalar(ip);
            var normalized_protocol: ?[]u8 = null;
            if (protocol_text) |protocol| {
                if (!std.ascii.eqlIgnoreCase(protocol, "tcp") and !std.ascii.eqlIgnoreCase(protocol, "udp")) {
                    return error.InvalidPort;
                }
                normalized_protocol = try dupeLower(allocator, protocol);
            }
            errdefer if (normalized_protocol) |p| allocator.free(p);

            const sandbox_copy = allocator.dupe(u8, sandbox) catch return error.OutOfMemory;
            errdefer allocator.free(sandbox_copy);
            const host_copy: ?[]u8 = if (host_text) |host| allocator.dupe(u8, host) catch return error.OutOfMemory else null;
            errdefer if (host_copy) |h| allocator.free(h);
            const ip_copy: ?[]u8 = if (host_ip_text) |ip| allocator.dupe(u8, ip) catch return error.OutOfMemory else null;
            return .{
                .sandbox = sandbox_copy,
                .host = host_copy,
                .host_ip = ip_copy,
                .protocol = normalized_protocol,
            };
        },
        else => return error.InvalidPort,
    }
}

fn parsePortShorthand(allocator: std.mem.Allocator, raw: []const u8) Error!PortMapping {
    if (raw.len == 0 or containsControlChars(raw)) return error.InvalidPort;
    var body = raw;
    var protocol: ?[]u8 = null;
    errdefer if (protocol) |p| allocator.free(p);
    if (std.mem.indexOfScalar(u8, raw, '/')) |slash| {
        body = raw[0..slash];
        const proto = raw[slash + 1 ..];
        if (!std.ascii.eqlIgnoreCase(proto, "tcp") and !std.ascii.eqlIgnoreCase(proto, "udp")) {
            return error.InvalidPort;
        }
        protocol = try dupeLower(allocator, proto);
    }
    var parts: [3][]const u8 = undefined;
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, body, ':');
    while (it.next()) |part| {
        if (count >= 3) return error.InvalidPort;
        parts[count] = part;
        count += 1;
    }
    if (count < 2) return error.InvalidPort;
    const host_part = if (count == 2) parts[0] else parts[1];
    const ip_part: ?[]const u8 = if (count == 3) parts[0] else null;
    const sandbox_part = if (count == 2) parts[1] else parts[2];
    try validatePortNumber(host_part);
    try validatePortNumber(sandbox_part);
    if (ip_part) |ip| try validateHostIpScalar(ip);

    const sandbox_copy = allocator.dupe(u8, sandbox_part) catch return error.OutOfMemory;
    errdefer allocator.free(sandbox_copy);
    const host_copy = allocator.dupe(u8, host_part) catch return error.OutOfMemory;
    errdefer allocator.free(host_copy);
    const ip_copy: ?[]u8 = if (ip_part) |ip| allocator.dupe(u8, ip) catch return error.OutOfMemory else null;
    return .{
        .sandbox = sandbox_copy,
        .host = host_copy,
        .host_ip = ip_copy,
        .protocol = protocol,
    };
}

fn buildPortValue(allocator: std.mem.Allocator, port: PortMapping) Error!Value {
    try validatePortNumber(port.sandbox);
    if (port.host) |h| try validatePortNumber(h);
    if (port.host_ip) |ip| try validateHostIpScalar(ip);
    const normalized_protocol: ?[]const u8 = if (port.protocol) |proto| blk: {
        if (std.ascii.eqlIgnoreCase(proto, "tcp")) break :blk "tcp";
        if (std.ascii.eqlIgnoreCase(proto, "udp")) break :blk "udp";
        return error.InvalidPort;
    } else null;
    var item = try newMapping(allocator);
    errdefer item.deinit(allocator);
    try mappingSetOwned(allocator, &item.mapping, "sandbox", try newPlainScalar(allocator, port.sandbox));
    if (port.host) |h| try mappingSetOwned(allocator, &item.mapping, "host", try newPlainScalar(allocator, h));
    if (port.host_ip) |ip| try mappingSetOwned(allocator, &item.mapping, "hostIP", try newPlainScalar(allocator, ip));
    if (normalized_protocol) |proto| try mappingSetOwned(allocator, &item.mapping, "protocol", try newPlainScalar(allocator, proto));
    return item;
}

fn normalizePortsInRoot(allocator: std.mem.Allocator, root: *Value) Error!void {
    const map = asMappingMut(root) orelse return;
    const existing = mappingGetConst(map, "ports") orelse return;
    const seq = switch (existing.*) {
        .sequence => |*s| s,
        else => return error.InvalidPort,
    };
    var normalized = try newSequence(allocator);
    var normalized_owned = true;
    defer if (normalized_owned) normalized.deinit(allocator);
    for (seq.items.items) |*item| {
        var port = try parsePortEntry(allocator, item);
        defer port.deinit(allocator);
        var built = try buildPortValue(allocator, port);
        normalized.sequence.items.append(allocator, built) catch {
            built.deinit(allocator);
            return error.OutOfMemory;
        };
    }
    normalized_owned = false;
    try mappingSetOwned(allocator, map, "ports", normalized);
}

fn validateKitArgs(value: *const Value) Error!void {
    const map = switch (value.*) {
        .mapping => |*m| m,
        else => return error.InvalidKit,
    };
    for (map.pairs.items) |*pair| {
        switch (pair.key) {
            .scalar => |s| if (containsControlChars(s.text)) return error.InvalidKit,
            else => return error.InvalidKit,
        }
        switch (pair.value) {
            .scalar => |s| if (containsControlChars(s.text)) return error.InvalidKit,
            else => return error.InvalidKit,
        }
    }
}

fn parseKitEntry(allocator: std.mem.Allocator, value: *const Value) Error!Kit {
    switch (value.*) {
        .scalar => |s| {
            if (s.text.len == 0 or containsControlChars(s.text)) return error.InvalidKit;
            const source = allocator.dupe(u8, s.text) catch return error.OutOfMemory;
            return .{ .source = source };
        },
        .mapping => |*map| {
            var source_text: ?[]const u8 = null;
            var args_clone: ?Value = null;
            errdefer if (args_clone) |*args| args.deinit(allocator);
            for (map.pairs.items) |*pair| {
                const key = switch (pair.key) {
                    .scalar => |s| s.text,
                    else => return error.InvalidKit,
                };
                if (std.mem.eql(u8, key, "source")) {
                    const text = switch (pair.value) {
                        .scalar => |s| s.text,
                        else => return error.InvalidKit,
                    };
                    if (text.len == 0 or containsControlChars(text)) return error.InvalidKit;
                    source_text = text;
                } else if (std.mem.eql(u8, key, "args")) {
                    try validateKitArgs(&pair.value);
                    args_clone = try cloneValue(allocator, &pair.value);
                } else return error.InvalidKit;
            }
            const source_text_value = source_text orelse return error.InvalidKit;
            const source = allocator.dupe(u8, source_text_value) catch return error.OutOfMemory;
            return .{ .source = source, .args = args_clone };
        },
        else => return error.InvalidKit,
    }
}

fn buildKitValue(allocator: std.mem.Allocator, kit: Kit) Error!Value {
    if (kit.source.len == 0 or containsControlChars(kit.source)) return error.InvalidKit;
    if (kit.args == null) return newStringScalar(allocator, kit.source);
    var item = try newMapping(allocator);
    errdefer item.deinit(allocator);
    try mappingSetOwned(allocator, &item.mapping, "source", try newStringScalar(allocator, kit.source));
    if (kit.args) |*args| {
        try validateKitArgs(args);
    }
    const args_copy = try cloneValue(allocator, &kit.args.?);
    try mappingSetOwned(allocator, &item.mapping, "args", args_copy);
    return item;
}

fn normalizeKitsInRoot(allocator: std.mem.Allocator, root: *Value) Error!void {
    const map = asMappingMut(root) orelse return;
    const existing = mappingGetConst(map, "kits") orelse return;
    const seq = switch (existing.*) {
        .sequence => |*s| s,
        else => return error.InvalidKit,
    };
    var kits: std.ArrayList(Kit) = .empty;
    defer {
        for (kits.items) |*kit| kit.deinit(allocator);
        kits.deinit(allocator);
    }
    for (seq.items.items) |*item| {
        var kit = try parseKitEntry(allocator, item);
        kits.append(allocator, kit) catch {
            kit.deinit(allocator);
            return error.OutOfMemory;
        };
    }
    var normalized = try newSequence(allocator);
    var normalized_owned = true;
    defer if (normalized_owned) normalized.deinit(allocator);
    for (kits.items) |kit| {
        var built = try buildKitValue(allocator, kit);
        normalized.sequence.items.append(allocator, built) catch {
            built.deinit(allocator);
            return error.OutOfMemory;
        };
    }
    normalized_owned = false;
    try mappingSetOwned(allocator, map, "kits", normalized);
}

fn validateMcpArgs(allocator: std.mem.Allocator, value: *const Value) Error!void {
    _ = allocator;
    const seq = switch (value.*) {
        .sequence => |*s| s,
        else => return error.InvalidMcpServer,
    };
    for (seq.items.items) |*item| {
        switch (item.*) {
            .scalar => |s| {
                if (containsControlChars(s.text)) return error.InvalidMcpServer;
            },
            else => return error.InvalidMcpServer,
        }
    }
}

fn parseMcpServerItem(allocator: std.mem.Allocator, value: *const Value, legacy_name: ?[]const u8) Error!McpServer {
    const map = asMappingConst(value) orelse return error.InvalidMcpServer;
    var name_text: ?[]const u8 = legacy_name;
    var command_text: ?[]const u8 = null;
    var url_text: ?[]const u8 = null;
    var args_clone: ?Value = null;
    errdefer if (args_clone) |*args| args.deinit(allocator);
    for (map.pairs.items) |*pair| {
        const key = switch (pair.key) {
            .scalar => |s| s.text,
            else => return error.InvalidMcpServer,
        };
        if (std.mem.eql(u8, key, "name")) {
            if (legacy_name != null) return error.InvalidMcpServer;
            const text = switch (pair.value) {
                .scalar => |s| s.text,
                else => return error.InvalidMcpServer,
            };
            name_text = text;
        } else if (std.mem.eql(u8, key, "command")) {
            const text = switch (pair.value) {
                .scalar => |s| s.text,
                else => return error.InvalidMcpServer,
            };
            if (text.len == 0 or containsControlChars(text)) return error.InvalidMcpServer;
            command_text = text;
        } else if (std.mem.eql(u8, key, "url")) {
            const text = switch (pair.value) {
                .scalar => |s| s.text,
                else => return error.InvalidMcpServer,
            };
            if (text.len == 0 or containsControlChars(text)) return error.InvalidMcpServer;
            url_text = text;
        } else if (std.mem.eql(u8, key, "args")) {
            try validateMcpArgs(allocator, &pair.value);
            args_clone = try cloneValue(allocator, &pair.value);
        } else return error.InvalidMcpServer;
    }
    const name_value = name_text orelse return error.InvalidMcpServer;
    if (name_value.len == 0 or containsControlChars(name_value)) return error.InvalidMcpServer;
    if ((command_text == null) == (url_text == null)) return error.InvalidMcpServer;

    const name_copy = allocator.dupe(u8, name_value) catch return error.OutOfMemory;
    errdefer allocator.free(name_copy);
    const command_copy: ?[]u8 = if (command_text) |cmd| allocator.dupe(u8, cmd) catch return error.OutOfMemory else null;
    errdefer if (command_copy) |cmd| allocator.free(cmd);
    const url_copy: ?[]u8 = if (url_text) |url| allocator.dupe(u8, url) catch return error.OutOfMemory else null;
    return .{
        .name = name_copy,
        .command = command_copy,
        .args = args_clone,
        .url = url_copy,
    };
}

fn parseMcpServersValue(allocator: std.mem.Allocator, value: *const Value) Error![]McpServer {
    var out: std.ArrayList(McpServer) = .empty;
    errdefer {
        for (out.items) |*server| server.deinit(allocator);
        out.deinit(allocator);
    }
    switch (value.*) {
        .sequence => |*seq| {
            for (seq.items.items) |*item| {
                var server = try parseMcpServerItem(allocator, item, null);
                out.append(allocator, server) catch {
                    server.deinit(allocator);
                    return error.OutOfMemory;
                };
            }
        },
        .mapping => |*map| {
            for (map.pairs.items) |*pair| {
                const name = switch (pair.key) {
                    .scalar => |s| s.text,
                    else => return error.InvalidMcpServer,
                };
                var server = try parseMcpServerItem(allocator, &pair.value, name);
                out.append(allocator, server) catch {
                    server.deinit(allocator);
                    return error.OutOfMemory;
                };
            }
        },
        else => return error.InvalidMcpServer,
    }
    return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn buildMcpServerValue(allocator: std.mem.Allocator, server: McpServer) Error!Value {
    if (server.name.len == 0 or containsControlChars(server.name)) return error.InvalidMcpServer;
    if (server.command) |cmd| {
        if (cmd.len == 0 or containsControlChars(cmd)) return error.InvalidMcpServer;
    }
    if (server.url) |url| {
        if (url.len == 0 or containsControlChars(url)) return error.InvalidMcpServer;
    }
    if ((server.command == null) == (server.url == null)) return error.InvalidMcpServer;
    if (server.args) |*args| try validateMcpArgs(allocator, args);
    var item = try newMapping(allocator);
    errdefer item.deinit(allocator);
    try mappingSetOwned(allocator, &item.mapping, "name", try newStringScalar(allocator, server.name));
    if (server.command) |cmd| try mappingSetOwned(allocator, &item.mapping, "command", try newStringScalar(allocator, cmd));
    if (server.args) |*args| {
        const args_copy = try cloneValue(allocator, args);
        try mappingSetOwned(allocator, &item.mapping, "args", args_copy);
    }
    if (server.url) |url| try mappingSetOwned(allocator, &item.mapping, "url", try newStringScalar(allocator, url));
    return item;
}

fn normalizeMcpInRoot(allocator: std.mem.Allocator, root: *Value) Error!void {
    const root_map = asMappingMut(root) orelse return;
    const mcp_value = mappingGetMut(root_map, "mcp") orelse return;
    const mcp_map = asMappingMut(mcp_value) orelse return error.InvalidMcpServer;
    const servers_value = mappingGetConst(mcp_map, "servers") orelse return;
    const servers = try parseMcpServersValue(allocator, servers_value);
    defer {
        for (servers) |*server| server.deinit(allocator);
        allocator.free(servers);
    }
    var normalized = try newSequence(allocator);
    var normalized_owned = true;
    defer if (normalized_owned) normalized.deinit(allocator);
    for (servers) |server| {
        var built = try buildMcpServerValue(allocator, server);
        normalized.sequence.items.append(allocator, built) catch {
            built.deinit(allocator);
            return error.OutOfMemory;
        };
    }
    normalized_owned = false;
    try mappingSetOwned(allocator, mcp_map, "servers", normalized);
}

const EmitBuffer = struct {
    allocator: std.mem.Allocator,
    list: std.ArrayList(u8) = .empty,
    oom: bool = false,
};

fn emitWriteHandler(data: ?*anyopaque, buffer: [*c]c.yaml_char_t, size: usize) callconv(.c) c_int {
    const ctx: *EmitBuffer = @ptrCast(@alignCast(data.?));
    if (size == 0) return 1;
    const slice = buffer[0..size];
    ctx.list.appendSlice(ctx.allocator, slice) catch {
        ctx.oom = true;
        return 0;
    };
    return 1;
}

fn extractTemplateHeader(allocator: std.mem.Allocator, text: []const u8) Error!?[]u8 {
    const body = if (std.mem.startsWith(u8, text, "\xEF\xBB\xBF")) text[3..] else text;
    var found: ?[]u8 = null;
    errdefer if (found) |f| allocator.free(f);
    var lines = std.mem.splitScalar(u8, body, '\n');
    while (lines.next()) |raw_line| {
        const line = if (raw_line.len > 0 and raw_line[raw_line.len - 1] == '\r')
            raw_line[0 .. raw_line.len - 1]
        else
            raw_line;
        const trimmed = std.mem.trim(u8, line, " \t");
        if (trimmed.len == 0) continue;
        if (trimmed[0] != '#') break;
        if (std.mem.startsWith(u8, trimmed, template_header_prefix)) {
            const rest = std.mem.trim(u8, trimmed[template_header_prefix.len..], " \t");
            try validateTemplateFilename(rest);
            if (found != null) return error.InvalidTemplateHeader;
            found = allocator.dupe(u8, rest) catch return error.OutOfMemory;
        }
    }
    return found;
}

fn cTag(allocator: std.mem.Allocator, ptr: [*c]c.yaml_char_t, default_tag: []const u8) Error![:0]u8 {
    if (ptr == null) return allocator.dupeSentinel(u8, default_tag, 0) catch return error.OutOfMemory;
    const slice = std.mem.span(@as([*:0]const u8, @ptrCast(ptr)));
    return allocator.dupeSentinel(u8, slice, 0) catch return error.OutOfMemory;
}

fn convertNode(
    allocator: std.mem.Allocator,
    doc: *c.yaml_document_t,
    id: c_int,
    depth: usize,
    node_count: *usize,
) Error!Value {
    if (depth > max_ast_depth) return error.MalformedYaml;
    if (node_count.* >= max_ast_nodes) return error.MalformedYaml;
    node_count.* += 1;
    const node = c.yaml_document_get_node(doc, id) orelse return error.MalformedYaml;
    switch (node.*.type) {
        yaml_scalar_node => {
            const len: usize = node.*.data.scalar.length;
            const raw_ptr = node.*.data.scalar.value;
            const bytes: []const u8 = if (raw_ptr == null or len == 0) "" else raw_ptr[0..len];
            const text = allocator.dupe(u8, bytes) catch return error.OutOfMemory;
            errdefer allocator.free(text);
            const tag = try cTag(allocator, node.*.tag, default_scalar_tag);
            return .{ .scalar = .{
                .text = text,
                .tag = tag,
                .style = scalarStyleFromC(node.*.data.scalar.style),
            } };
        },
        yaml_sequence_node => {
            const tag = try cTag(allocator, node.*.tag, default_sequence_tag);
            errdefer allocator.free(tag);
            var seq = Sequence{
                .tag = tag,
                .style = sequenceStyleFromC(node.*.data.sequence.style),
            };
            errdefer {
                for (seq.items.items) |*item| item.deinit(allocator);
                seq.items.deinit(allocator);
            }
            var ptr = node.*.data.sequence.items.start;
            while (ptr != node.*.data.sequence.items.top) : (ptr += 1) {
                var item = try convertNode(allocator, doc, ptr[0], depth + 1, node_count);
                seq.items.append(allocator, item) catch |err| {
                    item.deinit(allocator);
                    return err;
                };
            }
            return .{ .sequence = seq };
        },
        yaml_mapping_node => {
            const tag = try cTag(allocator, node.*.tag, default_mapping_tag);
            errdefer allocator.free(tag);
            var map = Mapping{
                .tag = tag,
                .style = mappingStyleFromC(node.*.data.mapping.style),
            };
            errdefer {
                for (map.pairs.items) |*pair| {
                    pair.key.deinit(allocator);
                    pair.value.deinit(allocator);
                }
                map.pairs.deinit(allocator);
            }
            var ptr = node.*.data.mapping.pairs.start;
            while (ptr != node.*.data.mapping.pairs.top) : (ptr += 1) {
                var pair = try convertPair(allocator, doc, ptr[0], depth + 1, node_count);
                switch (pair.key) {
                    .scalar => |new_key| {
                        for (map.pairs.items) |existing| {
                            switch (existing.key) {
                                .scalar => |existing_key| if (std.mem.eql(u8, existing_key.text, new_key.text)) {
                                    pair.key.deinit(allocator);
                                    pair.value.deinit(allocator);
                                    return error.MalformedYaml;
                                },
                                else => {},
                            }
                        }
                    },
                    else => {},
                }
                map.pairs.append(allocator, pair) catch |err| {
                    pair.key.deinit(allocator);
                    pair.value.deinit(allocator);
                    return err;
                };
            }
            return .{ .mapping = map };
        },
        else => return error.MalformedYaml,
    }
}

fn convertPair(
    allocator: std.mem.Allocator,
    doc: *c.yaml_document_t,
    raw: c.yaml_node_pair_t,
    depth: usize,
    node_count: *usize,
) Error!Pair {
    var key = try convertNode(allocator, doc, raw.key, depth, node_count);
    errdefer key.deinit(allocator);
    var value = try convertNode(allocator, doc, raw.value, depth, node_count);
    errdefer value.deinit(allocator);
    return .{ .key = key, .value = value };
}

fn scalarStyleFromC(style: c.yaml_scalar_style_t) ScalarStyle {
    return switch (style) {
        c.YAML_SINGLE_QUOTED_SCALAR_STYLE => .single_quoted,
        c.YAML_DOUBLE_QUOTED_SCALAR_STYLE => .double_quoted,
        c.YAML_LITERAL_SCALAR_STYLE => .literal,
        c.YAML_FOLDED_SCALAR_STYLE => .folded,
        else => .plain,
    };
}

fn scalarStyleToC(style: ScalarStyle) c.yaml_scalar_style_t {
    return switch (style) {
        .plain => c.YAML_PLAIN_SCALAR_STYLE,
        .single_quoted => c.YAML_SINGLE_QUOTED_SCALAR_STYLE,
        .double_quoted => c.YAML_DOUBLE_QUOTED_SCALAR_STYLE,
        .literal => c.YAML_LITERAL_SCALAR_STYLE,
        .folded => c.YAML_FOLDED_SCALAR_STYLE,
    };
}

fn sequenceStyleFromC(style: c.yaml_sequence_style_t) CollectionStyle {
    return switch (style) {
        c.YAML_FLOW_SEQUENCE_STYLE => .flow,
        else => .block,
    };
}

fn sequenceStyleToC(style: CollectionStyle) c.yaml_sequence_style_t {
    return switch (style) {
        .block => c.YAML_BLOCK_SEQUENCE_STYLE,
        .flow => c.YAML_FLOW_SEQUENCE_STYLE,
    };
}

fn mappingStyleFromC(style: c.yaml_mapping_style_t) CollectionStyle {
    return switch (style) {
        c.YAML_FLOW_MAPPING_STYLE => .flow,
        else => .block,
    };
}

fn mappingStyleToC(style: CollectionStyle) c.yaml_mapping_style_t {
    return switch (style) {
        .block => c.YAML_BLOCK_MAPPING_STYLE,
        .flow => c.YAML_FLOW_MAPPING_STYLE,
    };
}

fn lookupStringNeedsQuoting(text: []const u8) bool {
    if (text.len == 0) return true;
    const lower_tokens = [_][]const u8{
        "null", "~", "true", "false", "yes", "no", "on", "off", ".nan", ".inf", "-.inf", "+.inf",
    };
    for (lower_tokens) |tok| {
        if (std.ascii.eqlIgnoreCase(text, tok)) return true;
    }
    if (std.fmt.parseInt(i64, text, 0)) |_| return true else |_| {}
    if (std.fmt.parseFloat(f64, text)) |_| return true else |_| {}
    return false;
}

fn newMapping(allocator: std.mem.Allocator) Error!Value {
    const tag = allocator.dupeSentinel(u8, default_mapping_tag, 0) catch return error.OutOfMemory;
    return .{ .mapping = .{ .tag = tag } };
}

fn newSequence(allocator: std.mem.Allocator) Error!Value {
    const tag = allocator.dupeSentinel(u8, default_sequence_tag, 0) catch return error.OutOfMemory;
    return .{ .sequence = .{ .tag = tag } };
}

fn newPlainScalar(allocator: std.mem.Allocator, text: []const u8) Error!Value {
    const text_copy = allocator.dupe(u8, text) catch return error.OutOfMemory;
    errdefer allocator.free(text_copy);
    const tag = allocator.dupeSentinel(u8, default_scalar_tag, 0) catch return error.OutOfMemory;
    return .{ .scalar = .{ .text = text_copy, .tag = tag, .style = .plain } };
}

fn newStringScalar(allocator: std.mem.Allocator, text: []const u8) Error!Value {
    const text_copy = allocator.dupe(u8, text) catch return error.OutOfMemory;
    errdefer allocator.free(text_copy);
    const tag = allocator.dupeSentinel(u8, default_scalar_tag, 0) catch return error.OutOfMemory;
    return .{ .scalar = .{
        .text = text_copy,
        .tag = tag,
        .style = if (lookupStringNeedsQuoting(text)) .single_quoted else .plain,
    } };
}

fn emitValueToDoc(doc: *c.yaml_document_t, value: *const Value) Error!c_int {
    switch (value.*) {
        .scalar => |s| {
            if (!std.unicode.utf8ValidateSlice(s.text) or !std.unicode.utf8ValidateSlice(s.tag)) {
                return error.SerializationFailed;
            }
            const len = std.math.cast(c_int, s.text.len) orelse return error.SerializationFailed;
            const ptr: [*c]const c.yaml_char_t = if (s.text.len == 0) "" else s.text.ptr;
            const id = c.yaml_document_add_scalar(doc, s.tag.ptr, ptr, len, scalarStyleToC(s.style));
            if (id == 0) return error.OutOfMemory;
            return id;
        },
        .sequence => |seq| {
            if (!std.unicode.utf8ValidateSlice(seq.tag)) return error.SerializationFailed;
            const id = c.yaml_document_add_sequence(doc, seq.tag.ptr, sequenceStyleToC(seq.style));
            if (id == 0) return error.OutOfMemory;
            for (seq.items.items) |*item| {
                const item_id = try emitValueToDoc(doc, item);
                if (c.yaml_document_append_sequence_item(doc, id, item_id) == 0) return error.OutOfMemory;
            }
            return id;
        },
        .mapping => |map| {
            if (!std.unicode.utf8ValidateSlice(map.tag)) return error.SerializationFailed;
            const id = c.yaml_document_add_mapping(doc, map.tag.ptr, mappingStyleToC(map.style));
            if (id == 0) return error.OutOfMemory;
            for (map.pairs.items) |*pair| {
                const key_id = try emitValueToDoc(doc, &pair.key);
                const val_id = try emitValueToDoc(doc, &pair.value);
                if (c.yaml_document_append_mapping_pair(doc, id, key_id, val_id) == 0) return error.OutOfMemory;
            }
            return id;
        },
    }
}

fn asMappingConst(value: *const Value) ?*const Mapping {
    return switch (value.*) {
        .mapping => |*m| m,
        else => null,
    };
}

fn asMappingMut(value: *Value) ?*Mapping {
    return switch (value.*) {
        .mapping => |*m| m,
        else => null,
    };
}

fn mappingGetConst(map: *const Mapping, key: []const u8) ?*const Value {
    for (map.pairs.items) |*pair| {
        switch (pair.key) {
            .scalar => |s| if (std.mem.eql(u8, s.text, key)) return &pair.value,
            else => {},
        }
    }
    return null;
}

fn mappingGetMut(map: *Mapping, key: []const u8) ?*Value {
    for (map.pairs.items) |*pair| {
        switch (pair.key) {
            .scalar => |s| if (std.mem.eql(u8, s.text, key)) return &pair.value,
            else => {},
        }
    }
    return null;
}

fn mappingIndexConst(map: *const Mapping, key: []const u8) ?usize {
    for (map.pairs.items, 0..) |*pair, idx| {
        switch (pair.key) {
            .scalar => |s| if (std.mem.eql(u8, s.text, key)) return idx,
            else => {},
        }
    }
    return null;
}

fn mappingSetOwned(allocator: std.mem.Allocator, map: *Mapping, key: []const u8, value: Value) Error!void {
    var owned = value;
    errdefer owned.deinit(allocator);
    if (mappingIndexConst(map, key)) |idx| {
        map.pairs.items[idx].value.deinit(allocator);
        map.pairs.items[idx].value = owned;
        return;
    }
    var key_value = try newPlainScalar(allocator, key);
    errdefer key_value.deinit(allocator);
    try map.pairs.append(allocator, .{ .key = key_value, .value = owned });
}

fn mappingRemove(allocator: std.mem.Allocator, map: *Mapping, key: []const u8) bool {
    var removed_any = false;
    while (mappingIndexConst(map, key)) |idx| {
        var removed = map.pairs.orderedRemove(idx);
        removed.key.deinit(allocator);
        removed.value.deinit(allocator);
        removed_any = true;
    }
    return removed_any;
}

fn ensureMappingKey(allocator: std.mem.Allocator, map: *Mapping, key: []const u8) Error!*Mapping {
    if (mappingGetMut(map, key)) |existing| {
        if (existing.* == .mapping) return &existing.mapping;
    }
    const new_map = try newMapping(allocator);
    try mappingSetOwned(allocator, map, key, new_map);
    return &mappingGetMut(map, key).?.mapping;
}

fn parseMountsInto(allocator: std.mem.Allocator, value: *const Value, out: *std.ArrayList(Mount)) Error!void {
    switch (value.*) {
        .sequence => |seq| {
            for (seq.items.items) |*item| {
                var mount = try parseMountEntry(allocator, item);
                out.append(allocator, mount) catch |err| {
                    mount.deinit(allocator);
                    return err;
                };
            }
        },
        else => return error.InvalidWorkspaceMount,
    }
}

fn validateParsedWorkspaceMounts(allocator: std.mem.Allocator, root: *const Value) Error!void {
    const map = asMappingConst(root) orelse return;
    const value = mappingGetConst(map, "additionalWorkspaces") orelse return;
    var mounts: std.ArrayList(Mount) = .empty;
    defer {
        for (mounts.items) |*mount| mount.deinit(allocator);
        mounts.deinit(allocator);
    }
    try parseMountsInto(allocator, value, &mounts);
}

fn parseMountEntry(allocator: std.mem.Allocator, value: *const Value) Error!Mount {
    switch (value.*) {
        .scalar => |s| return parseShorthandMount(allocator, s.text),
        .mapping => |*map| {
            for (map.pairs.items) |*pair| {
                const key = switch (pair.key) {
                    .scalar => |s| s.text,
                    else => return error.InvalidWorkspaceMount,
                };
                if (!std.mem.eql(u8, key, "path") and
                    !std.mem.eql(u8, key, "target") and
                    !std.mem.eql(u8, key, "readOnly"))
                {
                    return error.InvalidWorkspaceMount;
                }
            }
            const path_value = mappingGetConst(map, "path") orelse return error.InvalidWorkspaceMount;
            const path_text = switch (path_value.*) {
                .scalar => |s| s.text,
                else => return error.InvalidWorkspaceMount,
            };
            if (path_text.len == 0) return error.InvalidWorkspaceMount;
            security.input.validateCliFolderMountHostPath(path_text) catch return error.InvalidWorkspaceMount;
            const path = allocator.dupe(u8, path_text) catch return error.OutOfMemory;
            errdefer allocator.free(path);
            var target: ?[]u8 = null;
            errdefer if (target) |t| allocator.free(t);
            if (mappingGetConst(map, "target")) |target_value| {
                switch (target_value.*) {
                    .scalar => |s| {
                        if (s.text.len > 0) {
                            security.input.validateContainerTargetPath(s.text) catch return error.InvalidWorkspaceMount;
                            target = allocator.dupe(u8, s.text) catch return error.OutOfMemory;
                        }
                    },
                    else => return error.InvalidWorkspaceMount,
                }
            }
            var read_only = false;
            if (mappingGetConst(map, "readOnly")) |ro_value| {
                const ro_text = switch (ro_value.*) {
                    .scalar => |s| s.text,
                    else => return error.InvalidWorkspaceMount,
                };
                if (std.ascii.eqlIgnoreCase(ro_text, "true")) {
                    read_only = true;
                } else if (std.ascii.eqlIgnoreCase(ro_text, "false")) {
                    read_only = false;
                } else {
                    return error.InvalidWorkspaceMount;
                }
            }
            return .{ .path = path, .target = target, .read_only = read_only };
        },
        else => return error.InvalidWorkspaceMount,
    }
}

fn parseShorthandMount(allocator: std.mem.Allocator, raw: []const u8) Error!Mount {
    if (raw.len == 0) return error.InvalidWorkspaceMount;
    var colon_count: usize = 0;
    for (raw) |ch| {
        if (ch == ':') colon_count += 1;
    }
    if (colon_count > 2) return error.InvalidWorkspaceMount;
    var host_part: []const u8 = raw;
    var target_part: ?[]const u8 = null;
    var read_only = false;
    if (colon_count == 1) {
        const p1 = std.mem.indexOfScalar(u8, raw, ':').?;
        host_part = raw[0..p1];
        const rest = raw[p1 + 1 ..];
        if (std.mem.eql(u8, rest, "ro")) {
            read_only = true;
        } else {
            target_part = rest;
        }
    } else if (colon_count == 2) {
        const p1 = std.mem.indexOfScalar(u8, raw, ':').?;
        const p2 = std.mem.indexOfScalarPos(u8, raw, p1 + 1, ':').?;
        host_part = raw[0..p1];
        target_part = raw[p1 + 1 .. p2];
        if (!std.mem.eql(u8, raw[p2 + 1 ..], "ro")) return error.InvalidWorkspaceMount;
        read_only = true;
    }
    if (host_part.len == 0) return error.InvalidWorkspaceMount;
    security.input.validateCliFolderMountHostPath(host_part) catch return error.InvalidWorkspaceMount;
    if (target_part) |t| {
        if (t.len == 0) return error.InvalidWorkspaceMount;
        security.input.validateContainerTargetPath(t) catch return error.InvalidWorkspaceMount;
    }
    const path = allocator.dupe(u8, host_part) catch return error.OutOfMemory;
    errdefer allocator.free(path);
    const target: ?[]u8 = if (target_part) |t| allocator.dupe(u8, t) catch return error.OutOfMemory else null;
    return .{ .path = path, .target = target, .read_only = read_only };
}

fn cloneMount(allocator: std.mem.Allocator, mount: Mount) Error!Mount {
    const path = allocator.dupe(u8, mount.path) catch return error.OutOfMemory;
    errdefer allocator.free(path);
    const target: ?[]u8 = if (mount.target) |t| allocator.dupe(u8, t) catch return error.OutOfMemory else null;
    return .{ .path = path, .target = target, .read_only = mount.read_only };
}

fn mountsEqual(a: Mount, b: Mount) bool {
    if (a.read_only != b.read_only) return false;
    if (!std.mem.eql(u8, a.path, b.path)) return false;
    const ta: ?[]const u8 = if (a.target) |t| (if (t.len > 0) t else null) else null;
    const tb: ?[]const u8 = if (b.target) |t| (if (t.len > 0) t else null) else null;
    if (ta == null or tb == null) return ta == null and tb == null;
    return std.mem.eql(u8, ta.?, tb.?);
}

fn containsMount(list: *const std.ArrayList(Mount), candidate: Mount) bool {
    for (list.items) |existing| {
        if (mountsEqual(existing, candidate)) return true;
    }
    return false;
}

fn buildWorkspaceItem(allocator: std.mem.Allocator, mount: Mount) Error!Value {
    var item = try newMapping(allocator);
    errdefer item.deinit(allocator);
    const item_map = &item.mapping;
    try mappingSetOwned(allocator, item_map, "path", try newStringScalar(allocator, mount.path));
    if (mount.target) |target| {
        if (target.len > 0) {
            try mappingSetOwned(allocator, item_map, "target", try newStringScalar(allocator, target));
        }
    }
    if (mount.read_only) {
        try mappingSetOwned(allocator, item_map, "readOnly", try newPlainScalar(allocator, "true"));
    }
    return item;
}

fn buildWorkspacesSequence(allocator: std.mem.Allocator, mounts: []const Mount) Error!Value {
    var seq_value = try newSequence(allocator);
    errdefer seq_value.deinit(allocator);
    for (mounts) |mount| {
        var item = try buildWorkspaceItem(allocator, mount);
        seq_value.sequence.items.append(allocator, item) catch |err| {
            item.deinit(allocator);
            return err;
        };
    }
    return seq_value;
}

fn normalizeWorkspacesInRoot(allocator: std.mem.Allocator, root: *Value) Error!void {
    const map = asMappingMut(root) orelse return;
    const existing = mappingGetConst(map, "additionalWorkspaces") orelse return;
    var mounts: std.ArrayList(Mount) = .empty;
    defer {
        for (mounts.items) |*m| m.deinit(allocator);
        mounts.deinit(allocator);
    }
    try parseMountsInto(allocator, existing, &mounts);
    const seq_value = try buildWorkspacesSequence(allocator, mounts.items);
    try mappingSetOwned(allocator, map, "additionalWorkspaces", seq_value);
}

fn enforceWritableEnvFilesFalse(allocator: std.mem.Allocator, value: *Value) Error!void {
    const map = asMappingMut(value) orelse return error.MalformedYaml;
    const sandbox_options = try ensureMappingKey(allocator, map, "sandboxOptions");
    try mappingSetOwned(allocator, sandbox_options, "writableEnvFiles", try newPlainScalar(allocator, "false"));
}

fn scrubValueSecrets(allocator: std.mem.Allocator, value: *Value) Error!void {
    const map = asMappingMut(value) orelse return;
    const secrets_value = mappingGetMut(map, "secrets") orelse return;
    const secrets_map = asMappingMut(secrets_value) orelse return;
    var idx: usize = 0;
    while (idx < secrets_map.pairs.items.len) {
        const service_map = asMappingMut(&secrets_map.pairs.items[idx].value) orelse {
            idx += 1;
            continue;
        };
        const removed = mappingRemove(allocator, service_map, "value");
        if (removed and service_map.pairs.items.len == 0) {
            var removed_pair = secrets_map.pairs.orderedRemove(idx);
            removed_pair.key.deinit(allocator);
            removed_pair.value.deinit(allocator);
            continue;
        }
        idx += 1;
    }
    if (secrets_map.pairs.items.len == 0) {
        _ = mappingRemove(allocator, map, "secrets");
    }
}

fn cloneValue(allocator: std.mem.Allocator, src: *const Value) Error!Value {
    var node_count: usize = 0;
    return cloneValueDepth(allocator, src, 0, &node_count);
}

fn cloneValueDepth(
    allocator: std.mem.Allocator,
    src: *const Value,
    depth: usize,
    node_count: *usize,
) Error!Value {
    if (depth > max_ast_depth) return error.MalformedYaml;
    if (node_count.* >= max_ast_nodes) return error.MalformedYaml;
    node_count.* += 1;
    switch (src.*) {
        .scalar => |s| {
            const text = allocator.dupe(u8, s.text) catch return error.OutOfMemory;
            errdefer allocator.free(text);
            const tag = allocator.dupeSentinel(u8, s.tag, 0) catch return error.OutOfMemory;
            return .{ .scalar = .{ .text = text, .tag = tag, .style = s.style } };
        },
        .sequence => |seq| {
            const tag = allocator.dupeSentinel(u8, seq.tag, 0) catch return error.OutOfMemory;
            errdefer allocator.free(tag);
            var out = Sequence{ .tag = tag, .style = seq.style };
            errdefer {
                for (out.items.items) |*item| item.deinit(allocator);
                out.items.deinit(allocator);
            }
            for (seq.items.items) |*item| {
                var copy = try cloneValueDepth(allocator, item, depth + 1, node_count);
                out.items.append(allocator, copy) catch |err| {
                    copy.deinit(allocator);
                    return err;
                };
            }
            return .{ .sequence = out };
        },
        .mapping => |map| {
            const tag = allocator.dupeSentinel(u8, map.tag, 0) catch return error.OutOfMemory;
            errdefer allocator.free(tag);
            var out = Mapping{ .tag = tag, .style = map.style };
            errdefer {
                for (out.pairs.items) |*pair| {
                    pair.key.deinit(allocator);
                    pair.value.deinit(allocator);
                }
                out.pairs.deinit(allocator);
            }
            for (map.pairs.items) |*pair| {
                var key_copy = try cloneValueDepth(allocator, &pair.key, depth + 1, node_count);
                const value_copy = cloneValueDepth(allocator, &pair.value, depth + 1, node_count) catch |err| {
                    key_copy.deinit(allocator);
                    return err;
                };
                out.pairs.append(allocator, .{ .key = key_copy, .value = value_copy }) catch |err| {
                    key_copy.deinit(allocator);
                    var tmp_value = value_copy;
                    tmp_value.deinit(allocator);
                    return err;
                };
            }
            return .{ .mapping = out };
        },
    }
}

fn mergeMapping(allocator: std.mem.Allocator, base: *Mapping, overlay: *const Mapping) Error!void {
    return mergeMappingImpl(allocator, base, overlay, null);
}

fn mergeMappingImpl(
    allocator: std.mem.Allocator,
    base: *Mapping,
    overlay: *const Mapping,
    skip_key: ?[]const u8,
) Error!void {
    for (overlay.pairs.items) |*overlay_pair| {
        const key = switch (overlay_pair.key) {
            .scalar => |s| s.text,
            else => null,
        };
        if (key) |key_text| {
            if (skip_key) |sk| {
                if (std.mem.eql(u8, key_text, sk)) continue;
            }
            if (mappingIndexConst(base, key_text)) |idx| {
                const base_value = &base.pairs.items[idx].value;
                const overlay_is_map = overlay_pair.value == .mapping;
                const base_is_map = base_value.* == .mapping;
                if (overlay_is_map and base_is_map) {
                    try mergeMapping(allocator, &base_value.mapping, &overlay_pair.value.mapping);
                    continue;
                }
                const copy = try cloneValue(allocator, &overlay_pair.value);
                base_value.deinit(allocator);
                base_value.* = copy;
                continue;
            }
        }
        var key_copy = try cloneValue(allocator, &overlay_pair.key);
        const value_copy = cloneValue(allocator, &overlay_pair.value) catch |err| {
            key_copy.deinit(allocator);
            return err;
        };
        base.pairs.append(allocator, .{ .key = key_copy, .value = value_copy }) catch |err| {
            key_copy.deinit(allocator);
            var tmp_value = value_copy;
            tmp_value.deinit(allocator);
            return err;
        };
    }
}

fn effectiveMountTarget(mount: Mount) ?[]const u8 {
    if (mount.target) |target| {
        if (target.len > 0) return target;
    }
    return null;
}

fn mountsConflict(a: Mount, b: Mount) bool {
    const ta = effectiveMountTarget(a);
    const tb = effectiveMountTarget(b);
    if (ta != null and tb != null and std.mem.eql(u8, ta.?, tb.?)) return true;
    if (!std.mem.eql(u8, a.path, b.path)) return false;
    return ta == null and tb == null;
}

fn mergeWorkspaceSequences(
    allocator: std.mem.Allocator,
    base_value: *const Value,
    overlay_value: *const Value,
) Error!Value {
    var mounts: std.ArrayList(Mount) = .empty;
    defer {
        for (mounts.items) |*m| m.deinit(allocator);
        mounts.deinit(allocator);
    }
    try parseMountsInto(allocator, base_value, &mounts);
    try parseMountsInto(allocator, overlay_value, &mounts);
    var i: usize = 0;
    while (i < mounts.items.len) {
        var j: usize = 0;
        while (j < i) {
            if (mountsConflict(mounts.items[j], mounts.items[i])) {
                var removed = mounts.orderedRemove(j);
                removed.deinit(allocator);
                i -= 1;
            } else {
                j += 1;
            }
        }
        i += 1;
    }
    return buildWorkspacesSequence(allocator, mounts.items);
}

test "FLD-STR-001.I2 parses shorthand and mapping additionalWorkspaces and serializes mappings" {
    // @test(FLD-STR-001.I2#ddf5179e)
    const allocator = std.testing.allocator;
    const text =
        \\additionalWorkspaces:
        \\  - "/host/a"
        \\  - "/host/b:ro"
        \\  - "/host/c:/target"
        \\  - "/host/d:/target:ro"
        \\  - path: /data
        \\    target: /workspace/data
        \\    readOnly: true
        \\  - path: /docs
        \\
    ;
    var doc = try Document.parse(allocator, text);
    defer doc.deinit(allocator);
    const mounts = try doc.additionalWorkspaces(allocator);
    defer {
        for (mounts) |*m| m.deinit(allocator);
        allocator.free(mounts);
    }
    try std.testing.expectEqual(@as(usize, 6), mounts.len);
    try std.testing.expectEqualStrings("/host/a", mounts[0].path);
    try std.testing.expect(!mounts[0].read_only);
    try std.testing.expectEqualStrings("/host/b", mounts[1].path);
    try std.testing.expect(mounts[1].read_only);
    try std.testing.expectEqualStrings("/target", mounts[2].target.?);
    try std.testing.expect(mounts[3].read_only);
    try std.testing.expectEqualStrings("/target", mounts[3].target.?);
    try std.testing.expectEqualStrings("/data", mounts[4].path);
    try std.testing.expectEqualStrings("/workspace/data", mounts[4].target.?);
    try std.testing.expect(mounts[4].read_only);
    try std.testing.expectEqualStrings("/docs", mounts[5].path);

    const out = try doc.serialize(allocator);
    defer allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "- /host/a") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "path: /host/a") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "readOnly: true") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "target: /target") != null);
}

test "FLD-STR-001.I3 command secrets clear mutually exclusive sources and never persist static values" {
    // @test(FLD-STR-001.I3#4a010857)
    const allocator = std.testing.allocator;
    const text =
        \\secrets:
        \\  api:
        \\    ref: vault://api
        \\    value: super-secret-value
        \\    env: API_TOKEN
        \\    file: /run/secret
        \\  db:
        \\    command: op read op://db
        \\    refresh: 1h
        \\
    ;
    var doc = try Document.parse(allocator, text);
    defer doc.deinit(allocator);
    try doc.upsertCommandSecret(allocator, "api", "op read op://api", "2h");
    const out = try doc.serialize(allocator);
    defer allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "super-secret-value") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "ref:") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "env:") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "file:") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "command: op read op://api") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "refresh: 2h") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "command: op read op://db") != null);
}

test "FLD-STR-001.I3 hasSecret, removeSecret and listCommandSecrets helpers manage local secrets" {
    // @test(FLD-STR-001.I3#4a010857)
    const allocator = std.testing.allocator;
    const text =
        \\schemaVersion: 1
        \\name: demo
        \\secrets:
        \\  api:
        \\    command: /usr/bin/true token
        \\    refresh: 2h
        \\  db:
        \\    ref: vault://db
        \\
    ;
    var doc = try Document.parse(allocator, text);
    defer doc.deinit(allocator);
    try std.testing.expect(doc.hasSecret("api"));
    try std.testing.expect(doc.hasSecret("db"));
    try std.testing.expect(!doc.hasSecret("missing"));

    const commands = try doc.listCommandSecrets(allocator);
    defer {
        for (commands) |*item| item.deinit(allocator);
        allocator.free(commands);
    }
    try std.testing.expectEqual(@as(usize, 1), commands.len);
    try std.testing.expectEqualStrings("api", commands[0].service);
    try std.testing.expectEqualStrings("/usr/bin/true token", commands[0].command);
    try std.testing.expectEqualStrings("2h", commands[0].refresh.?);

    try std.testing.expect(try doc.removeSecret(allocator, "api"));
    try std.testing.expect(!doc.hasSecret("api"));
    try std.testing.expect(!try doc.removeSecret(allocator, "api"));
    try std.testing.expect(try doc.removeSecret(allocator, "db"));
    try std.testing.expect(!doc.hasSecret("db"));
    const out = try doc.serialize(allocator);
    defer allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "secrets:") == null);

    const Runner = struct {
        fn run(alloc: std.mem.Allocator) !void {
            var parsed = try Document.parse(alloc, text);
            defer parsed.deinit(alloc);
            const list = try parsed.listCommandSecrets(alloc);
            defer {
                for (list) |*item| item.deinit(alloc);
                alloc.free(list);
            }
            _ = try parsed.removeSecret(alloc, "api");
            _ = try parsed.removeSecret(alloc, "db");
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Runner.run, .{});
}

test "FLD-STR-001.I5 fixture round-trip preserves all sections, workspace clone, header and name" {
    // @test(FLD-STR-001.I5#a175150d)
    const allocator = std.testing.allocator;
    const full = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "testdata/sbxenv/full.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(full);
    var doc = try Document.parse(allocator, full);
    defer doc.deinit(allocator);
    try std.testing.expectEqualStrings("team.yaml", doc.template.?);
    try doc.setNameIfMissing(allocator, "cli-override");
    try std.testing.expectEqualStrings("full-demo", doc.name().?);
    try doc.upsertCommandSecret(allocator, "api", "op read op://api", "1h");
    try doc.setWritableEnvFilesFalse(allocator);
    const out = try doc.serialize(allocator);
    defer allocator.free(out);
    try std.testing.expect(std.mem.startsWith(u8, out, "# perithek-template: team.yaml\n"));
    try std.testing.expect(std.mem.indexOf(u8, out, "clone: true") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "kits:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "env:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "FOO: bar") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "ports:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "mcp:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "args:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "verbose:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "entrypoint:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "entrypoint: /bin/bash") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "entrypoint: [\"/bin" ++ "/bash\"]") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "cmd:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "writableEnvFiles: false") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "writableEnvFiles: true") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "super-secret-value") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "ref:") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "command: op read op://api") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "command: op read op://vault/db") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "profile: strict") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "- \"/host/path\"") == null);

    var out_doc = try Document.parse(allocator, out);
    defer out_doc.deinit(allocator);
    const out_mounts = try out_doc.additionalWorkspaces(allocator);
    defer {
        for (out_mounts) |*m| m.deinit(allocator);
        allocator.free(out_mounts);
    }
    try std.testing.expectEqual(@as(usize, 6), out_mounts.len);
    try std.testing.expectEqualStrings("/host/path", out_mounts[0].path);
    try std.testing.expect(out_mounts[1].read_only);
    try std.testing.expectEqualStrings("/target", out_mounts[3].target.?);
    try std.testing.expect(out_mounts[3].read_only);
    const ws_value = out_doc.rootGet("workspace").?;
    const ws_map = asMappingConst(ws_value).?;
    const clone_value = mappingGetConst(ws_map, "clone").?;
    try std.testing.expectEqualStrings("true", clone_value.scalar.text);

    const minimal = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "testdata/sbxenv/minimal.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(minimal);
    var min_doc = try Document.parse(allocator, minimal);
    defer min_doc.deinit(allocator);
    const min_out = try min_doc.serialize(allocator);
    defer allocator.free(min_out);
    try std.testing.expectEqualStrings(minimal, min_out);
}

test "FLD-STR-001.I6 enforces writableEnvFiles false while preserving sandboxOptions" {
    // @test(FLD-STR-001.I6#64748f7d)
    const allocator = std.testing.allocator;
    var doc = try Document.parse(allocator, "sandboxOptions:\n  writableEnvFiles: true\n  profile: strict\n");
    defer doc.deinit(allocator);
    try doc.setWritableEnvFilesFalse(allocator);
    const out = try doc.serialize(allocator);
    defer allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "writableEnvFiles: false") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "profile: strict") != null);
}

test "FLD-STR-001.E2 malformed YAML returns typed MalformedYaml without panic or leak" {
    // @test(FLD-STR-001.E2#a60cce5d)
    const allocator = std.testing.allocator;
    const malformed = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "testdata/sbxenv/malformed.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(malformed);
    try std.testing.expectError(error.MalformedYaml, Document.parse(allocator, malformed));
    try std.testing.expectError(error.MalformedYaml, Document.parse(allocator, "a: [unclosed"));
    try std.testing.expectError(error.MalformedYaml, Document.parse(allocator, ":\n\t-"));
    try std.testing.expectError(error.MalformedYaml, Document.parse(allocator, "root: [a, b"));
}

test "FLD-STR-001.I5 validates template header filenames" {
    // @test(FLD-STR-001.I5#a175150d)
    try validateTemplateFilename("team.yaml");
    const invalid = [_][]const u8{
        "", ".yaml", ".yml", "/team.yaml", "../team.yaml", "a..b", "-team.yaml", "sub/team.yaml", "bad\x01.yaml", "bad\xC2\x80.yaml",
    };
    for (invalid) |name| {
        try std.testing.expectError(error.InvalidTemplateHeader, validateTemplateFilename(name));
    }
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidTemplateHeader, Document.parse(allocator, "# perithek-template: ../evil.yaml\nname: x\n"));
    var doc = try Document.parse(allocator, "# perithek-template: team.yaml\nname: x\n");
    defer doc.deinit(allocator);
    try std.testing.expectEqualStrings("team.yaml", doc.template.?);
}

test "FLD-STR-001 property: randomized mounts, secrets, headers and extra sections round-trip idempotently" {
    // @test(FLD-STR-001.I2#ddf5179e)
    // @test(FLD-STR-001.I3#4a010857)
    // @test(FLD-STR-001.I5#a175150d)
    // @test(FLD-STR-001.I6#64748f7d)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, iter: u32) !void {
            const has_header = rng.boolean();
            const header_buf = try std.fmt.allocPrint(
                allocator,
                "# perithek-template: tpl-{d}.yaml\n",
                .{iter},
            );
            defer allocator.free(header_buf);
            const header_line: []const u8 = if (has_header) header_buf else "";

            const n1 = rng.uintLessThan(u32, 10000);
            const n2 = rng.uintLessThan(u32, 10000);
            const first_ro = rng.boolean();
            const second_ro = rng.boolean();
            const second_target = rng.boolean();
            const refresh_opt = rng.boolean();
            const path1 = try std.fmt.allocPrint(allocator, "/host/one-{d}", .{n1});
            defer allocator.free(path1);
            const path2 = try std.fmt.allocPrint(allocator, "/host/two-{d}", .{n2});
            defer allocator.free(path2);
            const target2 = try std.fmt.allocPrint(allocator, "/target-{d}", .{n2});
            defer allocator.free(target2);
            const suffix1: []const u8 = if (first_ro) ":ro" else "";
            const target_line = if (second_target)
                try std.fmt.allocPrint(allocator, "    target: {s}\n", .{target2})
            else
                "";
            defer if (second_target) allocator.free(target_line);
            const ro_line: []const u8 = if (second_ro) "    readOnly: true\n" else "    readOnly: false\n";
            const raw_secret = try std.fmt.allocPrint(
                allocator,
                "rawSecret{d}x{d}",
                .{ iter, rng.uintLessThan(u32, 100000) },
            );
            defer allocator.free(raw_secret);
            const command = try std.fmt.allocPrint(allocator, "op read op://api-{d}", .{n1});
            defer allocator.free(command);

            const yaml = try std.fmt.allocPrint(
                allocator,
                "{s}schemaVersion: 1\n" ++
                    "name: prop-{d}\n" ++
                    "agent: claude\n" ++
                    "workspace:\n" ++
                    "  path: .\n" ++
                    "  clone: true\n" ++
                    "kits:\n" ++
                    "  - kit-{d}\n" ++
                    "env:\n" ++
                    "  PROP_KEY_{d}: prop-value-{d}\n" ++
                    "additionalWorkspaces:\n" ++
                    "  - \"{s}{s}\"\n" ++
                    "  - path: {s}\n" ++
                    "{s}{s}" ++
                    "sandboxOptions:\n" ++
                    "  writableEnvFiles: true\n" ++
                    "  profile: keep-{d}\n" ++
                    "secrets:\n" ++
                    "  api:\n" ++
                    "    ref: vault://api\n" ++
                    "    value: {s}\n",
                .{
                    header_line,
                    n1,
                    n2,
                    n2,
                    n2,
                    path1,
                    suffix1,
                    path2,
                    target_line,
                    ro_line,
                    n1,
                    raw_secret,
                },
            );
            defer allocator.free(yaml);

            var doc = try Document.parse(allocator, yaml);
            defer doc.deinit(allocator);
            if (has_header) {
                var tpl_buf: [32]u8 = undefined;
                const expected_tpl = try std.fmt.bufPrint(&tpl_buf, "tpl-{d}.yaml", .{iter});
                try std.testing.expectEqualStrings(expected_tpl, doc.templateFilename().?);
            } else {
                try std.testing.expect(doc.templateFilename() == null);
            }
            try doc.upsertCommandSecret(allocator, "api", command, if (refresh_opt) "1h" else null);
            try doc.setWritableEnvFilesFalse(allocator);
            const first = try doc.serialize(allocator);
            defer allocator.free(first);
            try std.testing.expect(std.mem.indexOf(u8, first, raw_secret) == null);
            try std.testing.expect(std.mem.indexOf(u8, first, "ref:") == null);
            try std.testing.expect(std.mem.indexOf(u8, first, "value:") == null);
            try std.testing.expect(std.mem.indexOf(u8, first, "writableEnvFiles: false") != null);
            try std.testing.expect(std.mem.indexOf(u8, first, "writableEnvFiles: true") == null);
            try std.testing.expect(std.mem.indexOf(u8, first, "clone: true") != null);
            try std.testing.expect(std.mem.indexOf(u8, first, "kit-") != null);
            try std.testing.expect(std.mem.indexOf(u8, first, "PROP_KEY_") != null);
            try std.testing.expect(std.mem.indexOf(u8, first, "profile: keep-") != null);
            try std.testing.expect(std.mem.indexOf(u8, first, "path: /host/one-") != null);
            if (has_header) {
                try std.testing.expect(std.mem.startsWith(u8, first, "# perithek-template: tpl-"));
            } else {
                try std.testing.expect(!std.mem.startsWith(u8, first, "# perithek-template:"));
            }

            var reparsed = try Document.parse(allocator, first);
            defer reparsed.deinit(allocator);
            const second = try reparsed.serialize(allocator);
            defer allocator.free(second);
            try std.testing.expectEqualStrings(first, second);

            const parsed_mounts = try reparsed.additionalWorkspaces(allocator);
            defer {
                for (parsed_mounts) |*m| m.deinit(allocator);
                allocator.free(parsed_mounts);
            }
            try std.testing.expectEqual(@as(usize, 2), parsed_mounts.len);
            try std.testing.expectEqualStrings(path1, parsed_mounts[0].path);
            try std.testing.expectEqual(first_ro, parsed_mounts[0].read_only);
            try std.testing.expectEqualStrings(path2, parsed_mounts[1].path);
            try std.testing.expectEqual(second_ro, parsed_mounts[1].read_only);
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "FLD-STR-001 OOM: codec parse, serialize, secret update and merge clean up on allocation failure" {
    // @test(FLD-STR-001.I5#a175150d)
    const text =
        \\schemaVersion: 1
        \\name: demo
        \\agent: claude
        \\workspace:
        \\  path: .
        \\  clone: true
        \\additionalWorkspaces:
        \\  - "/host/a:ro"
        \\  - path: /data
        \\    readOnly: true
        \\secrets:
        \\  api:
        \\    ref: vault://api
        \\
    ;
    const Runner = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var doc = try Document.parse(allocator, text);
            defer doc.deinit(allocator);
            try doc.setNameIfMissing(allocator, "demo");
            try doc.setWritableEnvFilesFalse(allocator);
            try doc.upsertCommandSecret(allocator, "api", "op read op://api", "1h");
            var mount = Mount{ .path = try allocator.dupe(u8, "/added"), .read_only = true };
            defer mount.deinit(allocator);
            try doc.addWorkspaces(allocator, &.{mount});
            const out = try doc.serialize(allocator);
            defer allocator.free(out);
            var overlay = try Document.parse(allocator, "agent: claude\nsandboxOptions:\n  writableEnvFiles: false\n");
            defer overlay.deinit(allocator);
            try doc.mergeOverlay(allocator, &overlay);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.run, .{});
}

test "FLD-STR-001.I3 I6 E2 rejects duplicate scalar keys in any YAML mapping" {
    // @test(FLD-STR-001.I3#4a010857)
    // @test(FLD-STR-001.I6#64748f7d)
    // @test(FLD-STR-001.E2#a60cce5d)
    const allocator = std.testing.allocator;
    const duplicates = [_][]const u8{
        "sandboxOptions:\n  writableEnvFiles: false\n  writableEnvFiles: true\n",
        "sandboxOptions:\n  writableEnvFiles: false\nsandboxOptions:\n  writableEnvFiles: false\n",
        "secrets:\n  api:\n    value: one\n    value: two\n",
        "secrets:\n  api:\n    ref: vault://a\n    ref: vault://b\n",
        "outer:\n  inner:\n    key: a\n    other: b\n    key: b\n",
    };
    for (duplicates) |text| {
        try std.testing.expectError(error.MalformedYaml, Document.parse(allocator, text));
    }
    // Identical keys in distinct mappings are valid.
    var ok = try Document.parse(allocator, "first:\n  key: a\nsecond:\n  key: b\n");
    defer ok.deinit(allocator);
}

test "FLD-STR-001.E2 rejects multi-document streams, trailing errors, and non-mapping roots" {
    // @test(FLD-STR-001.E2#a60cce5d)
    const allocator = std.testing.allocator;
    const invalid = [_][]const u8{
        "a: 1\n---\nb: 2\n",
        "a: 1\n---\n[unclosed\n",
        "- a\n- b\n",
        "hello\n",
        "42\n",
    };
    for (invalid) |text| {
        try std.testing.expectError(error.MalformedYaml, Document.parse(allocator, text));
    }
    var single = try Document.parse(allocator, "a: 1\n");
    defer single.deinit(allocator);
}

test "FLD-STR-001.E2 rejects YAML alias bombs with MalformedYaml without OOM or leak" {
    // @test(FLD-STR-001.E2#a60cce5d)
    const allocator = std.testing.allocator;
    const bomb =
        \\a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]
        \\b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]
        \\c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]
        \\d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]
        \\e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]
        \\f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]
        \\g: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f]
        \\h: &h [*g,*g,*g,*g,*g,*g,*g,*g,*g]
        \\
    ;
    try std.testing.expectError(error.MalformedYaml, Document.parse(allocator, bomb));
}

test "FLD-STR-001.I6 Document.serialize always enforces writableEnvFiles false directly" {
    // @test(FLD-STR-001.I6#64748f7d)
    const allocator = std.testing.allocator;

    var with_true = try Document.parse(allocator, "name: x\nsandboxOptions:\n  writableEnvFiles: true\n  profile: strict\n");
    defer with_true.deinit(allocator);
    const out_true = try with_true.serialize(allocator);
    defer allocator.free(out_true);
    try std.testing.expect(std.mem.indexOf(u8, out_true, "writableEnvFiles: false") != null);
    try std.testing.expect(std.mem.indexOf(u8, out_true, "writableEnvFiles: true") == null);
    try std.testing.expect(std.mem.indexOf(u8, out_true, "profile: strict") != null);
    try std.testing.expect(std.mem.indexOf(u8, out_true, "name: x") != null);

    var missing = try Document.parse(allocator, "name: x\nkits:\n  - go\n");
    defer missing.deinit(allocator);
    const out_missing = try missing.serialize(allocator);
    defer allocator.free(out_missing);
    try std.testing.expect(std.mem.indexOf(u8, out_missing, "writableEnvFiles: false") != null);
    try std.testing.expect(std.mem.indexOf(u8, out_missing, "kits:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out_missing, "name: x") != null);

    var bad_mapping = try Document.parse(allocator, "name: x\nsandboxOptions: \"bad\"\n");
    defer bad_mapping.deinit(allocator);
    const out_bad = try bad_mapping.serialize(allocator);
    defer allocator.free(out_bad);
    try std.testing.expect(std.mem.indexOf(u8, out_bad, "writableEnvFiles: false") != null);
    try std.testing.expect(std.mem.indexOf(u8, out_bad, "sandboxOptions:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out_bad, "\"bad\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, out_bad, "name: x") != null);
}

test "FLD-STR-001.I5 template header is top-level only, BOM-safe, and rejects dot filename" {
    // @test(FLD-STR-001.I5#a175150d)
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidTemplateHeader, validateTemplateFilename("."));

    var bom = try Document.parse(allocator, "\xEF\xBB\xBF# perithek-template: team.yaml\nname: x\n");
    defer bom.deinit(allocator);
    try std.testing.expectEqualStrings("team.yaml", bom.template.?);

    var leading = try Document.parse(allocator, "\n# ordinary comment\n# perithek-template: team.yaml\nname: x\n");
    defer leading.deinit(allocator);
    try std.testing.expectEqualStrings("team.yaml", leading.template.?);

    var trailing = try Document.parse(allocator, "name: x\n# perithek-template: evil.yaml\n");
    defer trailing.deinit(allocator);
    try std.testing.expect(trailing.template == null);

    var block = try Document.parse(allocator, "name: x\ndescription: |\n  # perithek-template: evil.yaml\n  body\n");
    defer block.deinit(allocator);
    try std.testing.expect(block.template == null);
}

test "FLD-STR-001.I3 rejects control characters in command secrets" {
    // @test(FLD-STR-001.I3#4a010857)
    const allocator = std.testing.allocator;
    var doc = try Document.parse(allocator, "name: x\n");
    defer doc.deinit(allocator);
    const bad_commands = [_][]const u8{
        "op read\x00",
        "op read\nop://api",
        "op read\top://api",
        "op read\x1b[31m",
        "op read\x7f",
        "op read\xC2\x80",
        "op read\xC2\x9F",
    };
    for (bad_commands) |cmd| {
        try std.testing.expectError(error.InvalidSecret, doc.upsertCommandSecret(allocator, "api", cmd, null));
    }
    const bad_refresh = [_][]const u8{
        "1h\n",
        "1h\x00",
        "1h\x7f",
        "1h\xC2\x85",
    };
    for (bad_refresh) |refresh| {
        try std.testing.expectError(error.InvalidSecret, doc.upsertCommandSecret(allocator, "api", "op read op://api", refresh));
    }
    try doc.upsertCommandSecret(allocator, "api", "op read op://api", "1h");
    const out = try doc.serialize(allocator);
    defer allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "command: op read op://api") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "refresh: 1h") != null);
}

test "FLD-STR-001.I2 I5 mergeOverlay combines and deduplicates additionalWorkspaces later-wins" {
    // @test(FLD-STR-001.I2#ddf5179e)
    // @test(FLD-STR-001.I5#a175150d)
    const allocator = std.testing.allocator;
    const base_text =
        \\additionalWorkspaces:
        \\  - path: /host/template
        \\  - path: /host/shared
        \\    target: /shared
        \\  - "/host/keep:ro"
        \\
    ;
    const overlay_text =
        \\additionalWorkspaces:
        \\  - path: /host/local
        \\  - path: /host/override
        \\    target: /shared
        \\  - path: /host/template
        \\    readOnly: false
        \\
    ;
    var base = try Document.parse(allocator, base_text);
    defer base.deinit(allocator);
    var overlay = try Document.parse(allocator, overlay_text);
    defer overlay.deinit(allocator);
    try base.mergeOverlay(allocator, &overlay);
    const mounts = try base.additionalWorkspaces(allocator);
    defer {
        for (mounts) |*m| m.deinit(allocator);
        allocator.free(mounts);
    }
    try std.testing.expectEqual(@as(usize, 4), mounts.len);
    try std.testing.expectEqualStrings("/host/keep", mounts[0].path);
    try std.testing.expect(mounts[0].read_only);
    try std.testing.expectEqualStrings("/host/local", mounts[1].path);
    try std.testing.expectEqualStrings("/host/override", mounts[2].path);
    try std.testing.expectEqualStrings("/shared", mounts[2].target.?);
    try std.testing.expectEqualStrings("/host/template", mounts[3].path);
    try std.testing.expect(!mounts[3].read_only);
}

test "FLD-STR-001.I8 structured codec reads and serializes verified sbx v0.54.1 fixtures strictly" {
    // @test(FLD-STR-001.I8#cef71b7e)
    const allocator = std.testing.allocator;
    const full = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "testdata/sbxenv/full.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(full);
    var doc = try Document.parse(allocator, full);
    defer doc.deinit(allocator);

    try std.testing.expect(doc.workspaceClone());
    var options = try doc.sandboxOptions(allocator);
    defer options.deinit(allocator);
    try std.testing.expectEqualStrings("4", options.cpus.?);
    try std.testing.expectEqualStrings("8g", options.memory.?);
    try std.testing.expectEqualStrings("readonly", options.skills.?);
    try std.testing.expectEqualStrings("strict", options.profile.?);
    try std.testing.expectEqualStrings("missing", options.pull_policy.?);
    try std.testing.expectEqualStrings("false", options.fuse.?);

    const env_entries = try doc.envEntries(allocator);
    defer {
        for (env_entries) |*entry| entry.deinit(allocator);
        allocator.free(env_entries);
    }
    try std.testing.expectEqual(@as(usize, 1), env_entries.len);
    try std.testing.expectEqualStrings("FOO", env_entries[0].key);
    try std.testing.expectEqualStrings("bar", env_entries[0].value);

    const ports = try doc.ports(allocator);
    defer {
        for (ports) |*port| port.deinit(allocator);
        allocator.free(ports);
    }
    try std.testing.expectEqual(@as(usize, 2), ports.len);
    try std.testing.expectEqualStrings("80", ports[0].sandbox);
    try std.testing.expectEqualStrings("8080", ports[0].host.?);
    try std.testing.expectEqualStrings("tcp", ports[0].protocol.?);
    try std.testing.expectEqualStrings("3000", ports[1].sandbox);
    try std.testing.expectEqualStrings("127.0.0.1", ports[1].host_ip.?);
    try std.testing.expectEqualStrings("udp", ports[1].protocol.?);

    const kits = try doc.kits(allocator);
    defer {
        for (kits) |*kit| kit.deinit(allocator);
        allocator.free(kits);
    }
    try std.testing.expectEqual(@as(usize, 3), kits.len);
    try std.testing.expectEqualStrings("go", kits[0].source);
    try std.testing.expect(kits[0].args == null);
    try std.testing.expectEqualStrings("org/kit:latest", kits[2].source);
    switch (kits[2].args.?) {
        .mapping => {},
        else => return error.TestUnexpectedResult,
    }

    const servers = try doc.mcpServers(allocator);
    defer {
        for (servers) |*server| server.deinit(allocator);
        allocator.free(servers);
    }
    try std.testing.expectEqual(@as(usize, 2), servers.len);
    try std.testing.expectEqualStrings("docs", servers[0].name);
    try std.testing.expectEqualStrings("docs-mcp", servers[0].command.?);
    try std.testing.expect(servers[0].args != null);
    try std.testing.expectEqualStrings("web", servers[1].name);
    try std.testing.expectEqualStrings("https://example.com/mcp", servers[1].url.?);

    const secrets = try doc.listSecretDeclarations(allocator);
    defer {
        for (secrets) |*secret| secret.deinit(allocator);
        allocator.free(secrets);
    }
    try std.testing.expectEqual(@as(usize, 2), secrets.len);
    try std.testing.expectEqual(SecretKind.ref, secrets[0].kind);
    try std.testing.expectEqualStrings("vault://api", secrets[0].value);
    try std.testing.expectEqual(SecretKind.command, secrets[1].kind);
    try std.testing.expectEqualStrings("op read op://vault/db", secrets[1].value);
    try std.testing.expectEqualStrings("1h", secrets[1].refresh.?);

    const out = try doc.serialize(allocator);
    defer allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "writableEnvFiles: false") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "writableEnvFiles: true") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "super-secret-value") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "sandbox: 80") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "hostIP: 127.0.0.1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "name: docs") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "clone: true") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "FOO: bar") != null);

    var reparsed = try Document.parse(allocator, out);
    defer reparsed.deinit(allocator);
    const out_servers = try reparsed.mcpServers(allocator);
    defer {
        for (out_servers) |*server| server.deinit(allocator);
        allocator.free(out_servers);
    }
    try std.testing.expectEqual(@as(usize, 2), out_servers.len);
    const out_ports = try reparsed.ports(allocator);
    defer {
        for (out_ports) |*port| port.deinit(allocator);
        allocator.free(out_ports);
    }
    try std.testing.expectEqual(@as(usize, 2), out_ports.len);
    const second = try reparsed.serialize(allocator);
    defer allocator.free(second);
    try std.testing.expectEqualStrings(out, second);
}

test "FLD-STR-001.I8 converts legacy port shorthand and mcp mapping and validates strict shapes" {
    // @test(FLD-STR-001.I8#cef71b7e)
    const allocator = std.testing.allocator;
    const legacy =
        \\schemaVersion: 1
        \\ports:
        \\  - "8080:80"
        \\  - "127.0.0.1:9000:90"
        \\mcp:
        \\  servers:
        \\    docs:
        \\      command: docs-mcp
        \\      args: ["--stdio"]
        \\
    ;
    var doc = try Document.parse(allocator, legacy);
    defer doc.deinit(allocator);
    const out = try doc.serialize(allocator);
    defer allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"8080:80\"") == null);
    var reparsed = try Document.parse(allocator, out);
    defer reparsed.deinit(allocator);
    const ports = try reparsed.ports(allocator);
    defer {
        for (ports) |*port| port.deinit(allocator);
        allocator.free(ports);
    }
    try std.testing.expectEqual(@as(usize, 2), ports.len);
    try std.testing.expectEqualStrings("80", ports[0].sandbox);
    try std.testing.expectEqualStrings("8080", ports[0].host.?);
    try std.testing.expectEqualStrings("127.0.0.1", ports[1].host_ip.?);
    try std.testing.expectEqualStrings("9000", ports[1].host.?);
    try std.testing.expectEqualStrings("90", ports[1].sandbox);
    const servers = try reparsed.mcpServers(allocator);
    defer {
        for (servers) |*server| server.deinit(allocator);
        allocator.free(servers);
    }
    try std.testing.expectEqual(@as(usize, 1), servers.len);
    try std.testing.expectEqualStrings("docs", servers[0].name);
    try std.testing.expectEqualStrings("docs-mcp", servers[0].command.?);

    // Protocol is normalized to lowercase consistently with parsePortEntry.
    var upper_proto = try Document.parse(allocator, "ports:\n  - sandbox: 80\n    protocol: TCP\n");
    defer upper_proto.deinit(allocator);
    const upper_out = try upper_proto.serialize(allocator);
    defer allocator.free(upper_out);
    try std.testing.expect(std.mem.indexOf(u8, upper_out, "protocol: tcp") != null);
    try std.testing.expect(std.mem.indexOf(u8, upper_out, "protocol: TCP") == null);
    var upper_reparsed = try Document.parse(allocator, upper_out);
    defer upper_reparsed.deinit(allocator);
    const upper_ports = try upper_reparsed.ports(allocator);
    defer {
        for (upper_ports) |*port| port.deinit(allocator);
        allocator.free(upper_ports);
    }
    try std.testing.expectEqualStrings("tcp", upper_ports[0].protocol.?);

    const invalid_docs = [_][]const u8{
        "sandboxOptions:\n  network: strict\n",
        "ports:\n  - host: 8080\n",
        "ports:\n  - sandbox: 80\n    bogus: 1\n",
        "ports:\n  - sandbox: 99999\n",
        "kits:\n  - args: [x]\n",
        "kits:\n  - source: go\n    args: [x]\n",
        "kits:\n  - source: go\n    args: mode\n",
        "kits:\n  - source: go\n    args:\n      mode:\n        nested: strict\n",
        "kits:\n  - source: go\n    args:\n      \"bad\\u0001\": strict\n",
        "kits:\n  - source: go\n    args:\n      mode: \"bad\\u0001\"\n",
        "kits:\n  - source: go\n    bogus: true\n",
        "mcp:\n  servers:\n    - command: docs\n",
        "mcp:\n  servers:\n    - name: docs\n      bogus: 1\n",
        "mcp:\n  servers:\n    - name: docs\n",
        "mcp:\n  servers:\n    - name: docs\n      command: docs-mcp\n      url: https://example.com/mcp\n",
        "sandboxOptions:\n  cpus: 0\n",
        "sandboxOptions:\n  cpus: -1\n",
        "sandboxOptions:\n  cpus: 4.5\n",
        "sandboxOptions:\n  cpus: four\n",
        "sandboxOptions:\n  fuse: [true]\n",
        "sandboxOptions:\n  gpu: {}\n",
        "sandboxOptions:\n  display: \"maybe\"\n",
        "sandboxOptions:\n  memory: \"bad\\u0001g\"\n",
    };
    for (invalid_docs) |text| {
        var bad = try Document.parse(allocator, text);
        defer bad.deinit(allocator);
        const res = bad.serialize(allocator);
        if (res) |bytes| {
            allocator.free(bytes);
            return error.TestUnexpectedResult;
        } else |_| {}
    }

    // Explicit negative test: mcp.servers[] cannot specify both command and url.
    var both_doc = try Document.parse(
        allocator,
        "mcp:\n  servers:\n    - name: docs\n      command: docs-mcp\n      url: https://example.com/mcp\n",
    );
    defer both_doc.deinit(allocator);
    try std.testing.expectError(error.InvalidMcpServer, both_doc.mcpServers(allocator));
    try std.testing.expectError(error.InvalidMcpServer, both_doc.serialize(allocator));

    // Quoted integer/boolean styles are normalized to plain scalars for sbx.
    var quoted_styles = try Document.parse(
        allocator,
        "sandboxOptions:\n  cpus: \"4\"\n  memory: \"8g\"\n  fuse: \"true\"\n  gpu: \"false\"\n",
    );
    defer quoted_styles.deinit(allocator);
    const normalized = try quoted_styles.serialize(allocator);
    defer allocator.free(normalized);
    try std.testing.expect(std.mem.indexOf(u8, normalized, "cpus: 4") != null);
    try std.testing.expect(std.mem.indexOf(u8, normalized, "cpus: \"4\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, normalized, "fuse: true") != null);
    try std.testing.expect(std.mem.indexOf(u8, normalized, "fuse: \"true\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, normalized, "gpu: false") != null);
    try std.testing.expect(std.mem.indexOf(u8, normalized, "gpu: \"false\"") == null);
}

test "FLD-STR-001.I8 structured setters write workspace env ports kits secrets and mcp then preserve untouched sections" {
    // @test(FLD-STR-001.I8#cef71b7e)
    // @test(FLD-STR-001.I5#a175150d)
    const allocator = std.testing.allocator;
    var doc = try Document.initEmpty(allocator);
    defer doc.deinit(allocator);
    try doc.setSchemaVersion(allocator, "1");
    try doc.setName(allocator, "structured");
    try doc.setAgent(allocator, "claude");
    try doc.setWorkspaceObject(allocator, ".", true);
    try doc.setSandboxOption(allocator, "cpus", "4");
    try doc.setSandboxOption(allocator, "memory", "8g");
    try doc.setSandboxOption(allocator, "skills", "readonly");
    try doc.setSandboxOption(allocator, "profile", "strict");
    try doc.setSandboxOption(allocator, "pullPolicy", "missing");
    try doc.setSandboxOption(allocator, "template", "ghcr.io/example/team");
    try doc.setSandboxOption(allocator, "fuse", "true");
    try doc.setEnvVar(allocator, "TOKEN_NAME", "value");
    var port1 = PortMapping{ .sandbox = try allocator.dupe(u8, "8080"), .host = try allocator.dupe(u8, "8080"), .protocol = try allocator.dupe(u8, "TCP") };
    defer port1.deinit(allocator);
    try doc.setPorts(allocator, &.{port1});
    var kit_args = try newMapping(allocator);
    var kit_args_owned = true;
    defer if (kit_args_owned) kit_args.deinit(allocator);
    try mappingSetOwned(allocator, &kit_args.mapping, "mode", try newStringScalar(allocator, "strict"));
    var kit1 = Kit{ .source = try allocator.dupe(u8, "org/kit:latest"), .args = kit_args };
    kit_args_owned = false;
    defer kit1.deinit(allocator);
    var kit2 = Kit{ .source = try allocator.dupe(u8, "go") };
    defer kit2.deinit(allocator);
    try doc.setKits(allocator, &.{ kit1, kit2 });
    try doc.upsertRefSecret(allocator, "api", "vault://api");
    var srv_args = try newSequence(allocator);
    var srv_args_owned = true;
    defer if (srv_args_owned) srv_args.deinit(allocator);
    try srv_args.sequence.items.append(allocator, try newStringScalar(allocator, "--stdio"));
    var server = McpServer{ .name = try allocator.dupe(u8, "docs"), .command = try allocator.dupe(u8, "docs-mcp"), .args = srv_args };
    srv_args_owned = false;
    defer server.deinit(allocator);
    try doc.setMcpServers(allocator, &.{server});
    try doc.setWritableEnvFilesFalse(allocator);

    // Preserve untouched raw sections verbatim through parse/serialize.
    const extra =
        "lifecycle:\n  marker: lifecycle-sentinel\nmounts:\n  - marker: mounts-sentinel\nbindings:\n  marker: bindings-sentinel\nregistries:\n  marker: registries-sentinel\ngpu:\n  marker: gpu-sentinel\ndisplay:\n  marker: display-sentinel\n";
    var raw = try Document.parse(allocator, extra);
    defer raw.deinit(allocator);
    try doc.mergeOverlay(allocator, &raw);
    const out = try doc.serialize(allocator);
    defer allocator.free(out);
    for ([_][]const u8{
        "clone: true",                "cpus: 4",                 "memory: 8g",                "skills: readonly",            "profile: strict",
        "pullPolicy: missing",        "fuse: true",              "TOKEN_NAME: value",         "sandbox: 8080",               "protocol: tcp",
        "source: org/kit:latest",     "mode: strict",            "name: docs",                "command: docs-mcp",           "ref: vault://api",
        "marker: lifecycle-sentinel", "marker: mounts-sentinel", "marker: bindings-sentinel", "marker: registries-sentinel", "marker: gpu-sentinel",
        "marker: display-sentinel",   "writableEnvFiles: false",
    }) |needle| {
        try std.testing.expect(std.mem.indexOf(u8, out, needle) != null);
    }
    var back = try Document.parse(allocator, out);
    defer back.deinit(allocator);
    try std.testing.expect(back.workspaceClone());
    var sopts = try back.sandboxOptions(allocator);
    defer sopts.deinit(allocator);
    try std.testing.expectEqualStrings("8g", sopts.memory.?);
    const ports = try back.ports(allocator);
    defer {
        for (ports) |*port| port.deinit(allocator);
        allocator.free(ports);
    }
    try std.testing.expectEqualStrings("8080", ports[0].sandbox);
    const secrets = try back.listSecretDeclarations(allocator);
    defer {
        for (secrets) |*secret| secret.deinit(allocator);
        allocator.free(secrets);
    }
    try std.testing.expectEqual(SecretKind.ref, secrets[0].kind);
}

test "FLD-STR-001.I8 property: randomized structured sections serialize strictly and round-trip idempotently" {
    // @test(FLD-STR-001.I8#cef71b7e)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, iter: u32) !void {
            var doc = try Document.initEmpty(allocator);
            defer doc.deinit(allocator);
            try doc.setSchemaVersion(allocator, "1");
            try doc.setName(allocator, "prop");
            try doc.setAgent(allocator, "claude");
            const clone = rng.boolean();
            try doc.setWorkspaceObject(allocator, ".", clone);
            var ports_buf: [2]PortMapping = undefined;
            for (&ports_buf, 0..) |*port, i| {
                port.* = .{
                    .sandbox = try std.fmt.allocPrint(allocator, "{d}", .{1000 + i}),
                    .host = if (i == 0 and rng.boolean()) try std.fmt.allocPrint(allocator, "{d}", .{5000 + iter}) else null,
                    .protocol = if (rng.boolean()) try allocator.dupe(u8, if (rng.boolean()) "tcp" else "udp") else null,
                };
            }
            defer for (&ports_buf) |*port| port.deinit(allocator);
            try doc.setPorts(allocator, &ports_buf);
            var arg_node = try newMapping(allocator);
            var arg_owned = true;
            defer if (arg_owned) arg_node.deinit(allocator);
            const arg_text = try std.fmt.allocPrint(allocator, "iter-{d}", .{iter});
            defer allocator.free(arg_text);
            try mappingSetOwned(allocator, &arg_node.mapping, "iter", try newStringScalar(allocator, arg_text));
            const include_args = rng.boolean();
            var kit = Kit{
                .source = try std.fmt.allocPrint(allocator, "kit-{d}", .{iter}),
                .args = if (include_args) arg_node else null,
            };
            if (include_args) arg_owned = false;
            defer kit.deinit(allocator);
            try doc.setKits(allocator, &.{kit});
            const server_name = try std.fmt.allocPrint(allocator, "srv-{d}", .{iter});
            defer allocator.free(server_name);
            var server = McpServer{
                .name = try allocator.dupe(u8, server_name),
            };
            defer server.deinit(allocator);
            if (rng.boolean()) {
                server.command = try std.fmt.allocPrint(allocator, "cmd-{d}", .{iter});
            } else {
                server.url = try std.fmt.allocPrint(allocator, "https://host-{d}.example.com/mcp", .{iter});
            }
            try doc.setMcpServers(allocator, &.{server});
            const env_key = try std.fmt.allocPrint(allocator, "PROP_{d}", .{iter});
            defer allocator.free(env_key);
            try doc.setEnvVar(allocator, env_key, "value");
            try doc.setSandboxOption(allocator, "memory", "8g");
            try doc.setWritableEnvFilesFalse(allocator);
            const first = try doc.serialize(allocator);
            defer allocator.free(first);
            try std.testing.expect(std.mem.indexOf(u8, first, "writableEnvFiles: false") != null);
            var reparsed = try Document.parse(allocator, first);
            defer reparsed.deinit(allocator);
            try std.testing.expectEqual(clone, reparsed.workspaceClone());
            const second = try reparsed.serialize(allocator);
            defer allocator.free(second);
            try std.testing.expectEqualStrings(first, second);
            const ports = try reparsed.ports(allocator);
            defer {
                for (ports) |*port| port.deinit(allocator);
                allocator.free(ports);
            }
            try std.testing.expectEqual(@as(usize, 2), ports.len);
            const servers = try reparsed.mcpServers(allocator);
            defer {
                for (servers) |*srv| srv.deinit(allocator);
                allocator.free(servers);
            }
            try std.testing.expectEqual(@as(usize, 1), servers.len);
            try std.testing.expectEqual(servers[0].command == null, servers[0].url != null);
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "FLD-STR-001.I8 decodes fixture top-level args mapping keeping untouched user sections" {
    // @test(FLD-STR-001.I8#cef71b7e)
    const allocator = std.testing.allocator;
    const text =
        \\schemaVersion: "1"
        \\name: env-args
        \\agent: claude
        \\args:
        \\  channel:
        \\    default: stable
        \\entrypoint: ["/usr/bin/bash"]
        \\sandboxOptions:
        \\  cpus: 2
        \\  fuse: false
        \\  gpu: false
        \\  display: false
        \\  writableEnvFiles: false
        \\
    ;
    var doc = try Document.parse(allocator, text);
    defer doc.deinit(allocator);
    const out = try doc.serialize(allocator);
    defer allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "channel:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "default: stable") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "entrypoint:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "entrypoint: [\"/usr/bin" ++ "/bash\"]") != null);
}

test "FLD-STR-001.I8 sandboxOptions reader rejects invalid styles types and control chars" {
    // @test(FLD-STR-001.I8#cef71b7e)
    const allocator = std.testing.allocator;
    const bad_docs = [_][]const u8{
        "sandboxOptions:\n  cpus: \"4\"\n",
        "sandboxOptions:\n  cpus: 0\n",
        "sandboxOptions:\n  cpus: -2\n",
        "sandboxOptions:\n  fuse: \"true\"\n",
        "sandboxOptions:\n  fuse: yes\n",
        "sandboxOptions:\n  gpu: {}\n",
        "sandboxOptions:\n  display: [true]\n",
        "sandboxOptions:\n  memory: \"8\\u0001g\"\n",
    };
    for (bad_docs) |text| {
        var bad = try Document.parse(allocator, text);
        defer bad.deinit(allocator);
        try std.testing.expectError(error.InvalidSandboxOptions, bad.sandboxOptions(allocator));
    }

    var valid = try Document.parse(allocator, "sandboxOptions:\n  cpus: 4\n  fuse: true\n  gpu: false\n  display: false\n  writableEnvFiles: false\n  template: \"true\"\n");
    defer valid.deinit(allocator);
    var opts = try valid.sandboxOptions(allocator);
    defer opts.deinit(allocator);
    try std.testing.expectEqualStrings("4", opts.cpus.?);
    try std.testing.expectEqualStrings("true", opts.fuse.?);
    try std.testing.expectEqualStrings("true", opts.template.?);

    var setter_doc = try Document.initEmpty(allocator);
    defer setter_doc.deinit(allocator);
    try setter_doc.setSandboxOption(allocator, "gpu", "false");
    try setter_doc.setSandboxOption(allocator, "display", "true");
    try std.testing.expectError(error.InvalidSandboxOptions, setter_doc.setSandboxOption(allocator, "cpus", "0"));
    try std.testing.expectError(error.InvalidSandboxOptions, setter_doc.setSandboxOption(allocator, "cpus", "four"));
    try std.testing.expectError(error.InvalidSandboxOptions, setter_doc.setSandboxOption(allocator, "fuse", "yes"));
    try std.testing.expectError(error.InvalidSandboxOptions, setter_doc.setSandboxOption(allocator, "memory", "8\x01g"));
    try setter_doc.setSandboxOption(allocator, "memory", "true");
    const setter_out = try setter_doc.serialize(allocator);
    defer allocator.free(setter_out);
    try std.testing.expect(std.mem.indexOf(u8, setter_out, "gpu: false") != null);
    try std.testing.expect(std.mem.indexOf(u8, setter_out, "display: true") != null);
    try std.testing.expect(std.mem.indexOf(u8, setter_out, "memory: 'true'") != null);
}

test "FLD-STR-001.I8 OOM: structured codec parse serialize setters and fixture normalization clean up" {
    // @test(FLD-STR-001.I8#cef71b7e)
    const allocator = std.testing.allocator;
    const full = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "testdata/sbxenv/full.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(full);

    const FreshRunner = struct {
        fn run(a: std.mem.Allocator) !void {
            var doc = try Document.initEmpty(a);
            defer doc.deinit(a);
            try doc.setSchemaVersion(a, "1");
            try doc.setName(a, "structured");
            try doc.setAgent(a, "claude");
            try doc.setWorkspaceObject(a, ".", true);
            try doc.setSandboxOption(a, "cpus", "4");
            try doc.setSandboxOption(a, "memory", "8g");
            try doc.setSandboxOption(a, "skills", "readonly");
            try doc.setSandboxOption(a, "profile", "strict");
            try doc.setSandboxOption(a, "pullPolicy", "missing");
            try doc.setSandboxOption(a, "template", "ghcr.io/example/team");
            try doc.setSandboxOption(a, "fuse", "true");
            try doc.setSandboxOption(a, "gpu", "false");
            try doc.setSandboxOption(a, "display", "false");
            try doc.setSandboxOption(a, "writableEnvFiles", "true");
            try doc.setEnvVar(a, "TOKEN_NAME", "value");
            var port = PortMapping{ .sandbox = try a.dupe(u8, "8080") };
            defer port.deinit(a);
            port.host = try a.dupe(u8, "8080");
            port.protocol = try a.dupe(u8, "TCP");
            try doc.setPorts(a, &.{port});
            var kit_args = try newMapping(a);
            var kit_args_owned = true;
            defer if (kit_args_owned) kit_args.deinit(a);
            try mappingSetOwned(a, &kit_args.mapping, "mode", try newStringScalar(a, "strict"));
            var kit = Kit{ .source = try a.dupe(u8, "org/kit:latest"), .args = kit_args };
            kit_args_owned = false;
            defer kit.deinit(a);
            try doc.setKits(a, &.{kit});
            try doc.upsertRefSecret(a, "api", "vault://api");
            var srv_args = try newSequence(a);
            var srv_args_owned = true;
            defer if (srv_args_owned) srv_args.deinit(a);
            const arg_scalar = try newStringScalar(a, "--stdio");
            srv_args.sequence.items.append(a, arg_scalar) catch |err| {
                var tmp = arg_scalar;
                tmp.deinit(a);
                return err;
            };
            var server = McpServer{ .name = try a.dupe(u8, "docs") };
            defer server.deinit(a);
            server.command = try a.dupe(u8, "docs-mcp");
            server.args = srv_args;
            srv_args_owned = false;
            try doc.setMcpServers(a, &.{server});
            try doc.setWritableEnvFilesFalse(a);
            const out = try doc.serialize(a);
            defer a.free(out);
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, FreshRunner.run, .{});

    const FixtureRunner = struct {
        fn run(a: std.mem.Allocator, text: []const u8) !void {
            var doc = try Document.parse(a, text);
            defer doc.deinit(a);
            var options = try doc.sandboxOptions(a);
            defer options.deinit(a);
            const ports = try doc.ports(a);
            defer {
                for (ports) |*p| p.deinit(a);
                a.free(ports);
            }
            const kits = try doc.kits(a);
            defer {
                for (kits) |*k| k.deinit(a);
                a.free(kits);
            }
            const servers = try doc.mcpServers(a);
            defer {
                for (servers) |*s| s.deinit(a);
                a.free(servers);
            }
            const secrets = try doc.listSecretDeclarations(a);
            defer {
                for (secrets) |*s| s.deinit(a);
                a.free(secrets);
            }
            const out = try doc.serialize(a);
            defer a.free(out);
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, FixtureRunner.run, .{full});
}

test "REVIEW-BUG folders mount parser ignores unknown keys silently flipping readonly" {
    const input = "schemaVersion: 1\nadditionalWorkspaces:\n  - path: /host/data\n    readonly: true\n    extra: keep\n";
    if (Document.parse(std.testing.allocator, input)) |doc_const| {
        var doc = doc_const;
        defer doc.deinit(std.testing.allocator);
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.InvalidWorkspaceMount, err);
    }
}

test "REVIEW-BUG folders validateTemplateFilename accepts invalid UTF-8 and whitespace" {
    try std.testing.expectError(error.InvalidTemplateHeader, validateTemplateFilename("bad\xff.yaml"));
    try std.testing.expectError(error.InvalidTemplateHeader, validateTemplateFilename(" team.yaml "));
}

test "REVIEW-BUG folders serializer reports invalid UTF-8 scalar as OutOfMemory" {
    const allocator = std.testing.allocator;
    var doc = try Document.initEmpty(allocator);
    defer doc.deinit(allocator);
    try doc.setAgent(allocator, "bad\xffagent");
    try std.testing.expectError(error.SerializationFailed, doc.serialize(allocator));
}

test "REVIEW-BUG folders SandboxOptions omits gpu and display fields" {
    try std.testing.expect(@hasField(SandboxOptions, "gpu"));
    try std.testing.expect(@hasField(SandboxOptions, "display"));
}
