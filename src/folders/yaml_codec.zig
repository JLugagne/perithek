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
    /// @implements(FLD-STR-001#d281651c)
    /// @implements(FLD-STR-001.I2#f68e7901)
    /// @implements(FLD-STR-001.I3#4a010857)
    /// @implements(FLD-STR-001.I5#c8c4fdbc)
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
    /// @implements(FLD-STR-001.I2#f68e7901)
    /// @implements(FLD-STR-001.I3#4a010857)
    /// @implements(FLD-STR-001.I5#c8c4fdbc)
    /// @implements(FLD-STR-001.I6#64748f7d)
    pub fn serialize(self: *const Document, allocator: std.mem.Allocator) Error![]u8 {
        var root_copy = try cloneValue(allocator, &self.root);
        defer root_copy.deinit(allocator);
        try scrubValueSecrets(allocator, &root_copy);
        try normalizeWorkspacesInRoot(allocator, &root_copy);
        try enforceWritableEnvFilesFalse(allocator, &root_copy);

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

        _ = try emitValueToDoc(&yaml_doc, &root_copy);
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

        if (self.template) |tpl| {
            const header = try std.fmt.allocPrint(allocator, "{s} {s}\n", .{ template_header_prefix, tpl });
            defer allocator.free(header);
            const out = allocator.alloc(u8, header.len + buf.list.items.len) catch return error.OutOfMemory;
            @memcpy(out[0..header.len], header);
            @memcpy(out[header.len..], buf.list.items);
            buf.list.deinit(allocator);
            return out;
        }
        return buf.list.toOwnedSlice(allocator) catch return error.OutOfMemory;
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
    /// @implements(FLD-STR-001.I2#f68e7901)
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
    /// @implements(FLD-STR-001.I2#f68e7901)
    /// @implements(FLD-STR-001.I5#c8c4fdbc)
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
    /// @implements(FLD-STR-001.I5#c8c4fdbc)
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
/// @implements(FLD-STR-001.I5#c8c4fdbc)
pub fn validateTemplateFilename(name: []const u8) Error!void {
    if (name.len == 0) return error.InvalidTemplateHeader;
    if (std.mem.eql(u8, name, ".")) return error.InvalidTemplateHeader;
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
            const len = std.math.cast(c_int, s.text.len) orelse return error.SerializationFailed;
            const ptr: [*c]const c.yaml_char_t = if (s.text.len == 0) "" else s.text.ptr;
            const id = c.yaml_document_add_scalar(doc, s.tag.ptr, ptr, len, scalarStyleToC(s.style));
            if (id == 0) return error.OutOfMemory;
            return id;
        },
        .sequence => |seq| {
            const id = c.yaml_document_add_sequence(doc, seq.tag.ptr, sequenceStyleToC(seq.style));
            if (id == 0) return error.OutOfMemory;
            for (seq.items.items) |*item| {
                const item_id = try emitValueToDoc(doc, item);
                if (c.yaml_document_append_sequence_item(doc, id, item_id) == 0) return error.OutOfMemory;
            }
            return id;
        },
        .mapping => |map| {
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

fn parseMountEntry(allocator: std.mem.Allocator, value: *const Value) Error!Mount {
    switch (value.*) {
        .scalar => |s| return parseShorthandMount(allocator, s.text),
        .mapping => |*map| {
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
    for (secrets_map.pairs.items) |*service_pair| {
        const service_map = asMappingMut(&service_pair.value) orelse continue;
        _ = mappingRemove(allocator, service_map, "value");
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
    // @test(FLD-STR-001.I2#f68e7901)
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
    // @test(FLD-STR-001.I5#c8c4fdbc)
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
    try std.testing.expect(std.mem.indexOf(u8, out, "entrypoint: /bin/bash") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "cmd:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "writableEnvFiles: false") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "writableEnvFiles: true") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "super-secret-value") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "ref:") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "command: op read op://api") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "command: op read op://vault/db") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "network: strict") != null);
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
    var doc = try Document.parse(allocator, "sandboxOptions:\n  writableEnvFiles: true\n  network: strict\n");
    defer doc.deinit(allocator);
    try doc.setWritableEnvFilesFalse(allocator);
    const out = try doc.serialize(allocator);
    defer allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "writableEnvFiles: false") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "network: strict") != null);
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
    // @test(FLD-STR-001.I5#c8c4fdbc)
    try validateTemplateFilename("team.yaml");
    const invalid = [_][]const u8{
        "", "/team.yaml", "../team.yaml", "a..b", "-team.yaml", "sub/team.yaml", "bad\x01.yaml", "bad\xC2\x80.yaml",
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
    // @test(FLD-STR-001.I2#f68e7901)
    // @test(FLD-STR-001.I3#4a010857)
    // @test(FLD-STR-001.I5#c8c4fdbc)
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
                    "  custom: keep-{d}\n" ++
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
            try std.testing.expect(std.mem.indexOf(u8, first, "custom: keep-") != null);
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
    // @test(FLD-STR-001.I5#c8c4fdbc)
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

    var with_true = try Document.parse(allocator, "name: x\nsandboxOptions:\n  writableEnvFiles: true\n  network: strict\n");
    defer with_true.deinit(allocator);
    const out_true = try with_true.serialize(allocator);
    defer allocator.free(out_true);
    try std.testing.expect(std.mem.indexOf(u8, out_true, "writableEnvFiles: false") != null);
    try std.testing.expect(std.mem.indexOf(u8, out_true, "writableEnvFiles: true") == null);
    try std.testing.expect(std.mem.indexOf(u8, out_true, "network: strict") != null);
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
    // @test(FLD-STR-001.I5#c8c4fdbc)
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
    // @test(FLD-STR-001.I2#f68e7901)
    // @test(FLD-STR-001.I5#c8c4fdbc)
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
