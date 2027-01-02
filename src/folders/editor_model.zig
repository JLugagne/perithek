const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");
const terminal = @import("terminal");
const yaml_codec = @import("yaml_codec.zig");
const sidecar_mod = @import("sidecar.zig");
const store_mod = @import("store.zig");
const templates = @import("templates.zig");

const max_file_bytes: usize = 1024 * 1024;
const max_path_bytes: usize = std.fs.max_path_bytes;

/// Top-level WYSIWYG sections on the right pane (`FLD-EDT-001.I3`).
pub const Section = enum {
    identity,
    options,
    network,
    runtime,

    pub fn index(self: Section) usize {
        return @backingInt(self);
    }

    pub fn fromIndex(index_in: usize) Section {
        return switch (@min(index_in, 3)) {
            0 => .identity,
            1 => .options,
            2 => .network,
            else => .runtime,
        };
    }

    pub fn title(self: Section) []const u8 {
        return switch (self) {
            .identity => "Identity",
            .options => "Options",
            .network => "Network",
            .runtime => "Runtime",
        };
    }

    pub fn next(self: Section) Section {
        return fromIndex((self.index() + 1) % 4);
    }

    pub fn prev(self: Section) Section {
        return fromIndex(if (self.index() == 0) 3 else self.index() - 1);
    }
};

/// Runtime sub-tabs (`FLD-EDT-001.I3` section 4).
pub const RuntimeTab = enum {
    env,
    ports,
    kits,
    secrets,
    mcp,

    pub const all = [_]RuntimeTab{ .env, .ports, .kits, .secrets, .mcp };

    pub fn label(self: RuntimeTab) []const u8 {
        return switch (self) {
            .env => "Env",
            .ports => "Ports",
            .kits => "Kits",
            .secrets => "Secrets",
            .mcp => "MCP",
        };
    }

    pub fn next(self: RuntimeTab) RuntimeTab {
        const idx = @backingInt(self);
        return all[(idx + 1) % all.len];
    }

    pub fn prev(self: RuntimeTab) RuntimeTab {
        const idx = @backingInt(self);
        return all[(idx + all.len - 1) % all.len];
    }
};

/// Template link mode stored in `./.perithek.yaml` (`FLD-EDT-001.I6`).
pub const TemplateMode = enum {
    standalone,
    override,

    pub fn label(self: TemplateMode) []const u8 {
        return switch (self) {
            .standalone => "Standalone",
            .override => "Override",
        };
    }
};

/// Save granularity reported by [`EditorModel`] and used by the live session
/// to choose recreation vs policy-only sync (`FLD-EDT-001.I8`).
pub const ChangeKind = enum {
    none,
    policy_only,
    creation,
};

/// Read-only effective sbx network rule row displayed in the editor Network section.
pub const EffectivePolicy = struct {
    allow: bool,
    host: []u8,
    source: []const u8,
};

/// Explicit typed error set for the editor model and persistence layer.
pub const Error = error{
    OutOfMemory,
    ReadFailed,
    MalformedYaml,
    InvalidSidecar,
    InvalidName,
    InvalidAgent,
    InvalidWorkspacePath,
    InvalidMount,
    InvalidHost,
    InvalidCpus,
    InvalidMemory,
    InvalidOption,
    InvalidProfile,
    InvalidPullPolicy,
    InvalidTemplateImage,
    InvalidEnvKey,
    InvalidPort,
    InvalidService,
    InvalidCommand,
    CommandLeadingWhitespace,
    CommandShellMetacharacter,
    CommandNotAbsolute,
    CommandNotExecutable,
    CommandInsideWritableMount,
    InvalidRefresh,
    InvalidSecret,
    InvalidMcp,
    InvalidTemplate,
    DuplicateHost,
    Conflict,
    Locked,
    WriteFailed,
    TemplateUnavailable,
};

/// Options for constructing an editor model against local files.
pub const Options = struct {
    local_path: []const u8 = "./sbxenv.yaml",
    templates_dir: ?[]const u8 = null,
    write_hooks: sidecar_mod.Hooks = .{},
    /// Optional sandbox name used when loading inherited policy sidecars.
    sandbox_name: []const u8 = "",
};

/// Pure WYSIWYG editor draft model for `sbxenv.yaml` + `.perithek.yaml`.
/// Owns a lossless YAML AST, validates every mutation before committing, and
/// renders a live preview without writing to disk until an explicit save.
/// @implements(FLD-EDT-001#63498bbe)
/// @implements(FLD-EDT-001.I1#97f8f911)
/// @implements(FLD-EDT-001.I4#720e816e)
/// @implements(FLD-EDT-001.I5#66dcc409)
/// @implements(FLD-EDT-001.I6#9d74e9d5)
/// @implements(FLD-EDT-001.I7#d471c32a)
/// @implements(FLD-EDT-001.E2#3b6a7874)
pub const EditorModel = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    local_path: []u8,
    templates_dir: ?[]u8 = null,
    doc: yaml_codec.Document,
    sidecar: sidecar_mod.Sidecar = .{},
    template_mode: TemplateMode = .standalone,
    template_name: ?[]u8 = null,
    inherited_doc: ?yaml_codec.Document = null,
    inherited_sidecar: ?sidecar_mod.Sidecar = null,
    effective_policies: []EffectivePolicy = &.{},
    file_on_disk: bool = false,
    needs_initialization: bool = false,
    dirty: bool = false,
    error_text: ?[]u8 = null,
    notice_text: ?[]u8 = null,
    baseline_yaml: []u8 = &.{},
    baseline_sidecar: []u8 = &.{},
    baseline_template: ?[]u8 = null,
    write_hooks: sidecar_mod.Hooks = .{},
    section: Section = .identity,
    runtime_tab: RuntimeTab = .env,
    selected_row: usize = 0,
    preview_scroll: usize = 0,
    form_scroll: usize = 0,
    visible_rows: usize = 1,
    show_yaml_preview: bool = false,

    /// Loads existing local sbxenv.yaml and sidecar, or marks template
    /// initialization mode when absent.
    /// @implements(FLD-EDT-001.I1#97f8f911)
    pub fn init(allocator: std.mem.Allocator, io: std.Io, options: Options) Error!EditorModel {
        security.input.validateHostPath(options.local_path) catch return error.InvalidWorkspacePath;
        if (options.templates_dir) |tdir| {
            security.input.validateHostPath(tdir) catch return error.InvalidWorkspacePath;
        }
        const local_copy = allocator.dupe(u8, options.local_path) catch return error.OutOfMemory;
        var local_owned = true;
        errdefer if (local_owned) allocator.free(local_copy);
        const templates_copy: ?[]u8 = if (options.templates_dir) |tdir|
            allocator.dupe(u8, tdir) catch return error.OutOfMemory
        else
            null;
        var templates_owned = templates_copy != null;
        errdefer if (templates_owned) if (templates_copy) |t| allocator.free(t);

        const bytes_opt = std.Io.Dir.cwd().readFileAlloc(io, local_copy, allocator, .limited(max_file_bytes)) catch |err| switch (err) {
            error.FileNotFound => null,
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ReadFailed,
        };
        if (bytes_opt) |bytes| {
            defer allocator.free(bytes);
            var doc = yaml_codec.Document.parse(allocator, bytes) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidTemplateHeader => return error.InvalidTemplate,
                else => return error.MalformedYaml,
            };
            var doc_owned = true;
            errdefer if (doc_owned) doc.deinit(allocator);
            var sidecar = sidecar_mod.readLocal(io, allocator, local_copy) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.MalformedYaml, error.InvalidSchema, error.UnknownKey, error.InvalidHost, error.InvalidTemplate, error.DuplicateHost, error.Conflict => return error.InvalidSidecar,
                else => return error.ReadFailed,
            };
            if (sidecar == null) sidecar = sidecar_mod.Sidecar.initEmpty();
            var sidecar_owned = true;
            errdefer if (sidecar_owned) if (sidecar) |*s| s.deinit(allocator);
            var model = EditorModel{
                .allocator = allocator,
                .io = io,
                .local_path = local_copy,
                .templates_dir = templates_copy,
                .doc = doc,
                .sidecar = sidecar.?,
                .file_on_disk = true,
                .write_hooks = options.write_hooks,
            };
            local_owned = false;
            templates_owned = false;
            doc_owned = false;
            sidecar_owned = false;
            errdefer model.deinit();
            const legacy = model.doc.templateFilename();
            const effective_template: ?[]const u8 = if (model.sidecar.template) |tpl| tpl else legacy;
            if (effective_template) |tpl| {
                yaml_codec.validateTemplateFilename(tpl) catch return error.InvalidTemplate;
                if (model.sidecar.template == null) {
                    model.sidecar.setTemplate(allocator, tpl) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return error.InvalidTemplate,
                    };
                }
                model.template_name = allocator.dupe(u8, tpl) catch return error.OutOfMemory;
                model.template_mode = .override;
                // The local file stays clean on save: template lives in .perithek.yaml.
                model.doc.clearTemplate(allocator);
            }
            model.loadInherited() catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {},
            };
            try model.captureBaseline();
            return model;
        }

        var doc = yaml_codec.Document.initEmpty(allocator) catch return error.OutOfMemory;
        var doc_owned = true;
        errdefer if (doc_owned) doc.deinit(allocator);
        doc.setSchemaVersion(allocator, "1") catch return error.OutOfMemory;
        doc.setWorkspace(allocator, ".") catch return error.OutOfMemory;
        doc.setWritableEnvFilesFalse(allocator) catch return error.OutOfMemory;
        var model = EditorModel{
            .allocator = allocator,
            .io = io,
            .local_path = local_copy,
            .templates_dir = templates_copy,
            .doc = doc,
            .sidecar = sidecar_mod.Sidecar.initEmpty(),
            .file_on_disk = false,
            .needs_initialization = true,
            .write_hooks = options.write_hooks,
        };
        local_owned = false;
        templates_owned = false;
        doc_owned = false;
        model.captureBaseline() catch |err| {
            model.deinit();
            return err;
        };
        return model;
    }

    /// Builds a model pre-populated in memory from a template candidate before
    /// any disk write (`FLD-TPL-001.I3` `e` shortcut and `perithek edit` init).
    pub fn initFromCandidate(
        allocator: std.mem.Allocator,
        io: std.Io,
        options: Options,
        candidate: *const templates.Candidate,
        mode: templates.Mode,
        agent_input: ?[]const u8,
        cli_name: ?[]const u8,
        workdir_basename: []const u8,
    ) Error!EditorModel {
        if (mode == .override and candidate.kind != .template_dir) return error.InvalidTemplate;
        security.input.validateHostPath(options.local_path) catch return error.InvalidWorkspacePath;
        var doc: yaml_codec.Document = undefined;
        if (mode == .copy) {
            if (candidate.kind == .minimal_blank) {
                doc = yaml_codec.Document.initEmpty(allocator) catch return error.OutOfMemory;
            } else {
                const source_path = candidate.source_path orelse return error.TemplateUnavailable;
                const bytes = std.Io.Dir.cwd().readFileAlloc(io, source_path, allocator, .limited(max_file_bytes)) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.TemplateUnavailable,
                };
                defer allocator.free(bytes);
                doc = yaml_codec.Document.parse(allocator, bytes) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.MalformedYaml,
                };
                doc.clearTemplate(allocator);
            }
        } else {
            doc = yaml_codec.Document.initEmpty(allocator) catch return error.OutOfMemory;
        }
        var doc_owned = true;
        errdefer if (doc_owned) doc.deinit(allocator);

        const agent_value: []const u8 = agent_input orelse candidate.declared_agent orelse return error.InvalidAgent;
        if (!terminal.cli.validateAgentName(agent_value)) return error.InvalidAgent;
        const resolved_name = sandbox.naming.resolve(.{
            .cli_name = cli_name,
            .sbxenv_name = null,
            .agent = agent_value,
            .workdir_basename = workdir_basename,
        }) catch return error.InvalidName;
        doc.setSchemaVersion(allocator, "1") catch |err| return mapCodecErr(err);
        doc.setAgent(allocator, agent_value) catch |err| return mapCodecErr(err);
        doc.setName(allocator, resolved_name.slice()) catch |err| return mapCodecErr(err);
        doc.setWorkspace(allocator, ".") catch |err| return mapCodecErr(err);
        doc.setWritableEnvFilesFalse(allocator) catch |err| return mapCodecErr(err);

        const local_copy = allocator.dupe(u8, options.local_path) catch return error.OutOfMemory;
        var local_owned = true;
        errdefer if (local_owned) allocator.free(local_copy);
        const templates_copy: ?[]u8 = if (options.templates_dir) |tdir|
            allocator.dupe(u8, tdir) catch return error.OutOfMemory
        else
            null;
        var templates_owned = templates_copy != null;
        errdefer if (templates_owned) if (templates_copy) |t| allocator.free(t);

        var model = EditorModel{
            .allocator = allocator,
            .io = io,
            .local_path = local_copy,
            .templates_dir = templates_copy,
            .doc = doc,
            .write_hooks = options.write_hooks,
            .file_on_disk = false,
        };
        local_owned = false;
        templates_owned = false;
        doc_owned = false;
        errdefer model.deinit();
        if (mode == .override) {
            const filename = candidate.filename orelse candidate.display_name;
            yaml_codec.validateTemplateFilename(filename) catch return error.InvalidTemplate;
            model.sidecar.setTemplate(allocator, filename) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidTemplate,
            };
            model.template_name = allocator.dupe(u8, filename) catch return error.OutOfMemory;
            model.template_mode = .override;
            model.loadInherited() catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {},
            };
        }
        try model.captureBaseline();
        return model;
    }

    pub fn deinit(self: *EditorModel) void {
        self.doc.deinit(self.allocator);
        self.sidecar.deinit(self.allocator);
        self.allocator.free(self.local_path);
        if (self.templates_dir) |tdir| self.allocator.free(tdir);
        if (self.template_name) |tpl| self.allocator.free(tpl);
        if (self.inherited_doc) |*d| d.deinit(self.allocator);
        if (self.inherited_sidecar) |*s| s.deinit(self.allocator);
        self.clearEffectivePolicies();
        if (self.error_text) |e| self.allocator.free(e);
        if (self.notice_text) |n| self.allocator.free(n);
        if (self.baseline_yaml.len > 0) self.allocator.free(self.baseline_yaml);
        if (self.baseline_sidecar.len > 0) self.allocator.free(self.baseline_sidecar);
        if (self.baseline_template) |tpl| self.allocator.free(tpl);
        self.* = undefined;
    }

    fn mapCodecErr(err: yaml_codec.Error) Error {
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidPort => error.InvalidPort,
            error.InvalidKit => error.InvalidMcp,
            error.InvalidMcpServer => error.InvalidMcp,
            error.InvalidSecret => error.InvalidSecret,
            error.InvalidSandboxOptions => error.InvalidOption,
            error.InvalidWorkspaceMount => error.InvalidMount,
            error.MalformedYaml => error.MalformedYaml,
            error.InvalidTemplateHeader => error.InvalidTemplate,
            error.SerializationFailed => error.WriteFailed,
        };
    }

    fn clearInherited(self: *EditorModel) void {
        if (self.inherited_doc) |*old| {
            old.deinit(self.allocator);
            self.inherited_doc = null;
        }
        if (self.inherited_sidecar) |*old| {
            old.deinit(self.allocator);
            self.inherited_sidecar = null;
        }
    }

    fn loadInherited(self: *EditorModel) Error!void {
        self.clearInherited();
        const tpl_name = self.template_name orelse return;
        const tdir = self.templates_dir orelse return;
        if (tdir.len == 0) return;
        const trimmed = std.mem.trimEnd(u8, tdir, "/");
        const path = std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ if (trimmed.len == 0) "/" else trimmed, tpl_name }) catch return error.OutOfMemory;
        defer self.allocator.free(path);
        const bytes = std.Io.Dir.cwd().readFileAlloc(self.io, path, self.allocator, .limited(max_file_bytes)) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return,
        };
        defer self.allocator.free(bytes);
        const doc = yaml_codec.Document.parse(self.allocator, bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return,
        };
        if (self.inherited_doc) |*old| old.deinit(self.allocator);
        self.inherited_doc = doc;

        const stem = if (std.mem.endsWith(u8, tpl_name, ".perithek.yaml"))
            tpl_name
        else if (std.mem.endsWith(u8, tpl_name, ".yaml"))
            tpl_name[0 .. tpl_name.len - 5]
        else if (std.mem.endsWith(u8, tpl_name, ".yml"))
            tpl_name[0 .. tpl_name.len - 4]
        else
            tpl_name;
        const sibling = std.fmt.allocPrint(self.allocator, "{s}/{s}.perithek.yaml", .{ if (trimmed.len == 0) "/" else trimmed, stem }) catch return error.OutOfMemory;
        defer self.allocator.free(sibling);
        const inherited_sidecar = sidecar_mod.readAt(self.io, self.allocator, sibling) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => null,
        };
        if (inherited_sidecar) |s| {
            if (self.inherited_sidecar) |*old| old.deinit(self.allocator);
            self.inherited_sidecar = s;
        }
    }

    fn captureBaseline(self: *EditorModel) Error!void {
        const yaml_bytes = self.doc.serialize(self.allocator) catch |err| return mapCodecErr(err);
        errdefer self.allocator.free(yaml_bytes);
        const side_bytes = try self.serializeSidecarEffective();
        errdefer if (side_bytes.len > 0) self.allocator.free(side_bytes);
        const template_bytes: ?[]u8 = if (self.sidecar.template) |tpl|
            self.allocator.dupe(u8, tpl) catch return error.OutOfMemory
        else
            null;
        errdefer if (template_bytes) |tpl| self.allocator.free(tpl);
        const old_yaml = self.baseline_yaml;
        const old_side = self.baseline_sidecar;
        const old_template = self.baseline_template;
        self.baseline_yaml = yaml_bytes;
        self.baseline_sidecar = side_bytes;
        self.baseline_template = template_bytes;
        if (old_yaml.len > 0) self.allocator.free(old_yaml);
        if (old_side.len > 0) self.allocator.free(old_side);
        if (old_template) |tpl| self.allocator.free(tpl);
    }

    fn serializeSidecarEffective(self: *const EditorModel) Error![]u8 {
        if (!self.sidecar.isActive()) return &.{};
        return self.sidecar.serialize(self.allocator) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.WriteFailed,
        };
    }

    fn clearError(self: *EditorModel) void {
        if (self.error_text) |e| self.allocator.free(e);
        self.error_text = null;
    }

    fn clearNotice(self: *EditorModel) void {
        if (self.notice_text) |n| self.allocator.free(n);
        self.notice_text = null;
    }

    fn setErrorMessage(self: *EditorModel, message: []const u8) void {
        const clean = security.display.sanitizeUiText(self.allocator, message) catch return;
        self.clearError();
        self.error_text = clean;
    }

    fn setNotice(self: *EditorModel, message: []const u8) Error!void {
        const clean = security.display.sanitizeUiText(self.allocator, message) catch return error.OutOfMemory;
        self.clearNotice();
        self.notice_text = clean;
    }

    fn fail(self: *EditorModel, err: Error, message: []const u8) Error {
        self.setErrorMessage(message);
        return err;
    }

    fn markDirty(self: *EditorModel) void {
        self.dirty = true;
    }

    pub fn inlineError(self: *const EditorModel) ?[]const u8 {
        return self.error_text;
    }

    pub fn notice(self: *const EditorModel) ?[]const u8 {
        return self.notice_text;
    }

    pub fn clearFeedback(self: *EditorModel) void {
        self.clearError();
        self.clearNotice();
    }

    /// Publishes a sanitized validation/error message from a dialog layer.
    pub fn failExternal(self: *EditorModel, message: []const u8) void {
        self.setErrorMessage(message);
    }

    /// Publishes a sanitized notice from a dialog layer (propagating OOM).
    pub fn setNoticeOwned(self: *EditorModel, message: []const u8) Error!void {
        try self.setNotice(message);
    }

    /// Serializes the generated `sbxenv.yaml` (without perithek comment headers)
    /// and appends the `.perithek.yaml` preview section when non-empty.
    pub fn previewAlloc(self: *EditorModel, allocator: std.mem.Allocator) Error![]u8 {
        self.doc.setWritableEnvFilesFalse(self.allocator) catch |err| return mapCodecErr(err);
        const local_bytes = self.doc.serialize(self.allocator) catch |err| return mapCodecErr(err);
        defer self.allocator.free(local_bytes);
        if (self.sidecar.isActive()) {
            const side_bytes = self.sidecar.serialize(self.allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.WriteFailed,
            };
            defer self.allocator.free(side_bytes);
            const sep = "\n\u{2500}\u{2500} .perithek.yaml \u{2500}\u{2500}\n";
            const needs_nl = local_bytes.len > 0 and local_bytes[local_bytes.len - 1] != '\n';
            const total = local_bytes.len + @as(usize, if (needs_nl) 1 else 0) + sep.len + side_bytes.len;
            const out = allocator.alloc(u8, total) catch return error.OutOfMemory;
            var pos: usize = 0;
            @memcpy(out[pos..][0..local_bytes.len], local_bytes);
            pos += local_bytes.len;
            if (needs_nl) {
                out[pos] = '\n';
                pos += 1;
            }
            @memcpy(out[pos..][0..sep.len], sep);
            pos += sep.len;
            @memcpy(out[pos..][0..side_bytes.len], side_bytes);
            return out;
        }
        return allocator.dupe(u8, local_bytes) catch return error.OutOfMemory;
    }

    pub fn hasCreationChanges(self: *EditorModel) bool {
        const template_changed = blk: {
            if (self.baseline_template) |base_tpl| {
                const current_tpl = self.sidecar.template orelse break :blk true;
                break :blk !std.mem.eql(u8, base_tpl, current_tpl);
            }
            break :blk self.sidecar.template != null;
        };
        if (template_changed) return true;
        const current = self.doc.serialize(self.allocator) catch return true;
        defer self.allocator.free(current);
        return !std.mem.eql(u8, current, self.baseline_yaml);
    }

    pub fn hasPolicyChanges(self: *EditorModel) bool {
        const current = self.serializeSidecarEffective() catch return true;
        defer if (current.len > 0) self.allocator.free(current);
        return !std.mem.eql(u8, current, self.baseline_sidecar);
    }

    pub fn changeKind(self: *EditorModel) ChangeKind {
        const creation = self.hasCreationChanges();
        const policy = self.hasPolicyChanges();
        if (!creation and !policy) return .none;
        if (policy and !creation) return .policy_only;
        return .creation;
    }

    pub fn isDirty(self: *EditorModel) bool {
        return self.changeKind() != .none;
    }

    /// Atomic save of both `sbxenv.yaml` and `.perithek.yaml`, rolling back the
    /// local file when the sidecar write fails (`FLD-EDT-001.E2`).
    /// @implements(FLD-EDT-001.I7#d471c32a)
    /// @implements(FLD-EDT-001.E2#3b6a7874)
    pub fn saveAll(self: *EditorModel) Error!void {
        self.clearFeedback();
        self.doc.setWritableEnvFilesFalse(self.allocator) catch |err| return mapCodecErr(err);
        self.doc.clearTemplate(self.allocator);
        self.doc.scrubStaticSecretValues(self.allocator) catch |err| return mapCodecErr(err);
        const yaml_bytes = self.doc.serialize(self.allocator) catch |err| {
            self.setErrorMessage("sbxenv.yaml validation failed; save blocked");
            return mapCodecErr(err);
        };
        defer self.allocator.free(yaml_bytes);
        const side_bytes = self.serializeSidecarEffective() catch |err| return err;
        defer if (side_bytes.len > 0) self.allocator.free(side_bytes);

        const old_local = std.Io.Dir.cwd().readFileAlloc(self.io, self.local_path, self.allocator, .limited(max_file_bytes)) catch |err| switch (err) {
            error.FileNotFound => null,
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                self.setErrorMessage("failed to read existing sbxenv.yaml before save");
                return error.ReadFailed;
            },
        };
        defer if (old_local) |b| self.allocator.free(b);

        store_mod.atomicWrite(self.io, self.allocator, self.local_path, yaml_bytes, self.write_hooks) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                self.setErrorMessage("failed to write sbxenv.yaml atomically");
                return error.WriteFailed;
            },
        };
        sidecar_mod.saveLocal(self.io, self.allocator, self.local_path, &self.sidecar, self.write_hooks) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                // Roll back local file so a failed sidecar save leaves existing files intact.
                if (old_local) |old| {
                    store_mod.atomicWrite(self.io, self.allocator, self.local_path, old, .{}) catch |log_err| security.log.warn("failed to restore local sbxenv after save failure", log_err);
                } else {
                    std.Io.Dir.cwd().deleteFile(self.io, self.local_path) catch |log_err| security.log.warn("failed to remove local sbxenv after save failure", log_err);
                }
                self.setErrorMessage("failed to write .perithek.yaml atomically; previous files kept");
                return error.WriteFailed;
            },
        };
        self.file_on_disk = true;
        self.needs_initialization = false;
        self.dirty = false;
        try self.captureBaseline();
        try self.setNotice("Saved sbxenv.yaml and .perithek.yaml");
    }

    /// Atomically saves only `./.perithek.yaml`, leaving `./sbxenv.yaml` untouched
    /// (`FLD-EDT-001.I8` policy-only path).
    pub fn saveSidecarOnly(self: *EditorModel) Error!void {
        self.clearFeedback();
        sidecar_mod.saveLocal(self.io, self.allocator, self.local_path, &self.sidecar, self.write_hooks) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                self.setErrorMessage("failed to write .perithek.yaml atomically; previous file kept");
                return error.WriteFailed;
            },
        };
        const side_bytes = self.serializeSidecarEffective() catch return error.OutOfMemory;
        const template_copy: ?[]u8 = if (self.sidecar.template) |tpl|
            self.allocator.dupe(u8, tpl) catch {
                if (side_bytes.len > 0) self.allocator.free(side_bytes);
                return error.OutOfMemory;
            }
        else
            null;
        if (self.baseline_sidecar.len > 0) self.allocator.free(self.baseline_sidecar);
        self.baseline_sidecar = side_bytes;
        if (self.baseline_template) |old_tpl| self.allocator.free(old_tpl);
        self.baseline_template = template_copy;
        self.dirty = self.hasCreationChanges();
        try self.setNotice("Saved .perithek.yaml");
    }

    // ------------------------------------------------------------------
    // Navigation
    // ------------------------------------------------------------------

    pub fn selectSection(self: *EditorModel, section: Section) void {
        self.section = section;
        self.selected_row = 0;
        self.form_scroll = 0;
        self.clearFeedback();
    }

    pub fn nextSection(self: *EditorModel) void {
        self.selectSection(self.section.next());
    }

    pub fn prevSection(self: *EditorModel) void {
        self.selectSection(self.section.prev());
    }

    pub fn selectRuntimeTab(self: *EditorModel, tab: RuntimeTab) void {
        self.runtime_tab = tab;
        self.selected_row = 0;
        self.form_scroll = 0;
        self.clearFeedback();
    }

    pub fn rowCount(self: *const EditorModel) usize {
        return switch (self.section) {
            .identity => 5 + self.localMountCount() + self.inheritedMountCount(),
            .options => 9,
            .network => 1 + self.sidecar.policies.total() + self.inheritedPolicyCount() + self.effective_policies.len,
            .runtime => self.runtimeRowCount(),
        };
    }

    pub fn inheritedPolicyCount(self: *const EditorModel) usize {
        if (self.inherited_sidecar) |*s| return s.policies.total();
        return 0;
    }

    pub fn effectivePolicies(self: *const EditorModel) []const EffectivePolicy {
        return self.effective_policies;
    }

    pub fn effectivePolicyCount(self: *const EditorModel) usize {
        return self.effective_policies.len;
    }

    pub fn clearEffectivePolicies(self: *EditorModel) void {
        for (self.effective_policies) |pol| self.allocator.free(pol.host);
        if (self.effective_policies.len > 0) self.allocator.free(self.effective_policies);
        self.effective_policies = &.{};
    }

    /// Stores active network rules from `sbx policy ls` as read-only display rows.
    pub fn setEffectivePolicies(self: *EditorModel, rules: []const sandbox.backend.PolicyRule) error{OutOfMemory}!void {
        var list: std.ArrayList(EffectivePolicy) = .empty;
        errdefer {
            for (list.items) |pol| self.allocator.free(pol.host);
            list.deinit(self.allocator);
        }
        for (rules) |*rule| {
            if (!std.ascii.eqlIgnoreCase(rule.resource_type, "network")) continue;
            if (rule.status) |status| {
                if (!std.ascii.eqlIgnoreCase(status, "active")) continue;
            }
            const allow = if (std.ascii.eqlIgnoreCase(rule.decision, "allow"))
                true
            else if (std.ascii.eqlIgnoreCase(rule.decision, "deny"))
                false
            else
                continue;
            const source = effectivePolicySource(rule);
            for (rule.resources) |resource| {
                if (resource.len == 0) continue;
                const host = self.allocator.dupe(u8, resource) catch return error.OutOfMemory;
                list.append(self.allocator, .{ .allow = allow, .host = host, .source = source }) catch {
                    self.allocator.free(host);
                    return error.OutOfMemory;
                };
            }
        }
        const owned = list.toOwnedSlice(self.allocator) catch return error.OutOfMemory;
        self.clearEffectivePolicies();
        self.effective_policies = owned;
    }

    fn runtimeRowCount(self: *const EditorModel) usize {
        switch (self.runtime_tab) {
            .env => {
                const items = self.doc.envEntries(self.allocator) catch return 0;
                defer {
                    for (items) |*item| item.deinit(self.allocator);
                    if (items.len > 0) self.allocator.free(items);
                }
                return items.len;
            },
            .ports => {
                const items = self.doc.ports(self.allocator) catch return 0;
                defer {
                    for (items) |*item| item.deinit(self.allocator);
                    if (items.len > 0) self.allocator.free(items);
                }
                return items.len;
            },
            .kits => {
                const items = self.doc.kits(self.allocator) catch return 0;
                defer {
                    for (items) |*item| item.deinit(self.allocator);
                    if (items.len > 0) self.allocator.free(items);
                }
                return items.len;
            },
            .secrets => {
                const items = self.doc.listSecretDeclarations(self.allocator) catch return 0;
                defer {
                    for (items) |*item| item.deinit(self.allocator);
                    if (items.len > 0) self.allocator.free(items);
                }
                return items.len;
            },
            .mcp => {
                const items = self.doc.mcpServers(self.allocator) catch return 0;
                defer {
                    for (items) |*item| item.deinit(self.allocator);
                    if (items.len > 0) self.allocator.free(items);
                }
                return items.len;
            },
        }
    }

    fn freeRowCountData(self: *const EditorModel, tab: RuntimeTab, ptr: anytype) void {
        switch (tab) {
            .env => {
                const items: []yaml_codec.EnvEntry = ptr;
                for (items) |*item| item.deinit(self.allocator);
                if (items.len > 0) self.allocator.free(items);
            },
            .ports => {
                const items: []yaml_codec.PortMapping = ptr;
                for (items) |*item| item.deinit(self.allocator);
                if (items.len > 0) self.allocator.free(items);
            },
            .kits => {
                const items: []yaml_codec.Kit = ptr;
                for (items) |*item| item.deinit(self.allocator);
                if (items.len > 0) self.allocator.free(items);
            },
            .secrets => {
                const items: []yaml_codec.SecretDeclaration = ptr;
                for (items) |*item| item.deinit(self.allocator);
                if (items.len > 0) self.allocator.free(items);
            },
            .mcp => {
                const items: []yaml_codec.McpServer = ptr;
                for (items) |*item| item.deinit(self.allocator);
                if (items.len > 0) self.allocator.free(items);
            },
        }
    }

    pub fn moveSelection(self: *EditorModel, delta: isize) void {
        const total = self.rowCount();
        if (total == 0) {
            self.selected_row = 0;
            return;
        }
        const last: isize = @intCast(total - 1);
        const cur: isize = @intCast(@min(self.selected_row, total - 1));
        self.selected_row = @intCast(std.math.clamp(cur + delta, 0, last));
        self.clearFeedback();
    }

    pub fn moveSelectionPage(self: *EditorModel, forward: bool) void {
        const total = self.rowCount();
        if (total == 0) return;
        const step: isize = @intCast(self.pageSize());
        self.moveSelection(if (forward) step else -step);
    }

    pub fn pageSize(self: *const EditorModel) usize {
        if (self.visible_rows <= 1) return 1;
        return self.visible_rows - 1;
    }

    pub fn scrollPreview(self: *EditorModel, delta: isize) void {
        const cur: isize = @intCast(self.preview_scroll);
        self.preview_scroll = @intCast(@max(0, cur + delta));
    }

    pub fn resetPreviewScroll(self: *EditorModel) void {
        self.preview_scroll = 0;
    }

    pub fn setVisibleRows(self: *EditorModel, rows: usize) void {
        self.visible_rows = if (rows == 0) 1 else rows;
    }

    pub fn toggleNarrowPane(self: *EditorModel) void {
        self.show_yaml_preview = !self.show_yaml_preview;
    }

    // ------------------------------------------------------------------
    // Field getters
    // ------------------------------------------------------------------

    pub fn name(self: *const EditorModel) []const u8 {
        return self.doc.name() orelse "";
    }

    pub fn agent(self: *const EditorModel) []const u8 {
        return self.doc.agent() orelse "";
    }

    pub fn workspacePath(self: *const EditorModel) []const u8 {
        return self.doc.primaryWorkspace() orelse ".";
    }

    pub fn workspaceClone(self: *const EditorModel) bool {
        return self.doc.workspaceClone();
    }

    pub fn templateName(self: *const EditorModel) ?[]const u8 {
        return self.template_name;
    }

    pub fn templateBadge(self: *const EditorModel) []const u8 {
        return switch (self.template_mode) {
            .override => "[Override]",
            .standalone => "[Standalone]",
        };
    }

    pub fn optionValue(self: *const EditorModel, key: []const u8) ?[]const u8 {
        if (std.mem.eql(u8, key, "writableEnvFiles")) return "false";
        const root_map = mappingConst(&self.doc.root) orelse return null;
        const options = mappingGetConst(root_map, "sandboxOptions") orelse return null;
        const options_map = mappingConst(options) orelse return null;
        const value = mappingGetConst(options_map, key) orelse return null;
        return switch (value.*) {
            .scalar => |s| s.text,
            else => null,
        };
    }

    pub fn inheritedValue(self: *const EditorModel, key: []const u8) ?[]const u8 {
        const doc = self.inherited_doc orelse return null;
        const root_map = mappingConst(&doc.root) orelse return null;
        const value = mappingGetConst(root_map, key) orelse return null;
        return switch (value.*) {
            .scalar => |s| s.text,
            else => null,
        };
    }

    pub fn inheritedOption(self: *const EditorModel, key: []const u8) ?[]const u8 {
        const doc = self.inherited_doc orelse return null;
        const root_map = mappingConst(&doc.root) orelse return null;
        const options = mappingGetConst(root_map, "sandboxOptions") orelse return null;
        const options_map = mappingConst(options) orelse return null;
        const value = mappingGetConst(options_map, key) orelse return null;
        return switch (value.*) {
            .scalar => |s| s.text,
            else => null,
        };
    }

    pub fn localMountCount(self: *const EditorModel) usize {
        const mount_items = self.doc.additionalWorkspaces(self.allocator) catch return 0;
        const copy = mount_items;
        defer {
            for (copy) |*m| m.deinit(self.allocator);
            if (copy.len > 0) self.allocator.free(copy);
        }
        return copy.len;
    }

    pub fn inheritedMountCount(self: *const EditorModel) usize {
        const doc = self.inherited_doc orelse return 0;
        const mount_items = doc.additionalWorkspaces(self.allocator) catch return 0;
        const copy = mount_items;
        defer {
            for (copy) |*m| m.deinit(self.allocator);
            if (copy.len > 0) self.allocator.free(copy);
        }
        return copy.len;
    }

    pub fn mounts(self: *const EditorModel, allocator: std.mem.Allocator) Error![]yaml_codec.Mount {
        return self.doc.additionalWorkspaces(allocator) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidMount,
        };
    }

    pub fn inheritedMounts(self: *const EditorModel, allocator: std.mem.Allocator) Error![]yaml_codec.Mount {
        const doc = self.inherited_doc orelse return allocator.alloc(yaml_codec.Mount, 0) catch error.OutOfMemory;
        return doc.additionalWorkspaces(allocator) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidMount,
        };
    }

    pub fn envEntries(self: *const EditorModel, allocator: std.mem.Allocator) Error![]yaml_codec.EnvEntry {
        return self.doc.envEntries(allocator) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.MalformedYaml,
        };
    }

    pub fn ports(self: *const EditorModel, allocator: std.mem.Allocator) Error![]yaml_codec.PortMapping {
        return self.doc.ports(allocator) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidPort,
        };
    }

    pub fn kits(self: *const EditorModel, allocator: std.mem.Allocator) Error![]yaml_codec.Kit {
        return self.doc.kits(allocator) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidMcp,
        };
    }

    pub fn secrets(self: *const EditorModel, allocator: std.mem.Allocator) Error![]yaml_codec.SecretDeclaration {
        return self.doc.listSecretDeclarations(allocator) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.MalformedYaml,
        };
    }

    pub fn mcpServers(self: *const EditorModel, allocator: std.mem.Allocator) Error![]yaml_codec.McpServer {
        return self.doc.mcpServers(allocator) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidMcp,
        };
    }

    pub fn policies(self: *const EditorModel) *const sidecar_mod.Policies {
        return &self.sidecar.policies;
    }

    pub fn inheritedPolicies(self: *const EditorModel) ?*const sidecar_mod.Policies {
        if (self.inherited_sidecar) |*s| return &s.policies;
        return null;
    }

    // ------------------------------------------------------------------
    // Field mutations (validate before commit)
    // ------------------------------------------------------------------

    /// @implements(FLD-EDT-001.I4#720e816e)
    pub fn setNameValue(self: *EditorModel, value: []const u8) Error!void {
        const trimmed = std.mem.trim(u8, value, " \t");
        const root_map = mappingMut(&self.doc.root) orelse return self.fail(error.MalformedYaml, "sbxenv.yaml root is not a mapping");
        if (trimmed.len == 0) {
            _ = removeMappingKey(self.allocator, root_map, "name");
            self.markDirty();
            self.clearError();
            return;
        }
        security.input.validateSandboxName(trimmed) catch return self.fail(error.InvalidName, "invalid sandbox name");
        self.doc.setName(self.allocator, trimmed) catch |err| return mapCodecErr(err);
        self.markDirty();
        self.clearError();
    }

    /// @implements(FLD-EDT-001.I4#720e816e)
    pub fn setAgentValue(self: *EditorModel, value: []const u8) Error!void {
        const trimmed = std.mem.trim(u8, value, " \t");
        if (!terminal.cli.validateAgentName(trimmed)) return self.fail(error.InvalidAgent, "invalid agent identifier");
        self.doc.setAgent(self.allocator, trimmed) catch |err| return mapCodecErr(err);
        self.markDirty();
        self.clearError();
    }

    /// @implements(FLD-EDT-001.I4#720e816e)
    pub fn setWorkspacePathValue(self: *EditorModel, value: []const u8) Error!void {
        if (value.len == 0) return self.fail(error.InvalidWorkspacePath, "workspace path is required");
        security.input.validateHostPath(value) catch return self.fail(error.InvalidWorkspacePath, "invalid workspace path");
        const encloses = self.writableMountEnclosesCommandSecret(value) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return self.fail(error.InvalidCommand, "could not verify command secret enclosure"),
        };
        if (encloses) return self.fail(error.CommandInsideWritableMount, "workspace encloses a declared command secret executable");
        if (self.workspaceClone()) {
            self.doc.setWorkspaceObject(self.allocator, value, true) catch |err| return mapCodecErr(err);
        } else {
            self.doc.setWorkspace(self.allocator, value) catch |err| return mapCodecErr(err);
        }
        self.markDirty();
        self.clearError();
    }

    pub fn setWorkspaceClone(self: *EditorModel, clone: bool) Error!void {
        self.doc.setWorkspaceObject(self.allocator, self.workspacePath(), clone) catch |err| return mapCodecErr(err);
        self.markDirty();
        self.clearError();
    }

    fn validMemorySyntax(value: []const u8) bool {
        if (value.len == 0) return false;
        var digits_end: usize = 0;
        while (digits_end < value.len and std.ascii.isDigit(value[digits_end])) digits_end += 1;
        if (digits_end == 0) return false;
        if (value[0] == '0') return false;
        if (digits_end == value.len) return true;
        if (digits_end + 1 != value.len) return false;
        return switch (std.ascii.toLower(value[digits_end])) {
            'k', 'm', 'g', 't' => true,
            else => false,
        };
    }

    pub fn validProfileName(value: []const u8) bool {
        if (value.len == 0 or value.len > 128) return false;
        if (value[0] == '-') return false;
        for (value) |ch| {
            if (ch <= 0x20 or ch >= 0x7f) return false;
            if (ch == '/') return false;
        }
        return true;
    }

    fn validProfile(value: []const u8) bool {
        return validProfileName(value);
    }

    /// @implements(FLD-EDT-001.I4#720e816e)
    pub fn setOptionValue(self: *EditorModel, key: []const u8, value: []const u8) Error!void {
        if (std.mem.eql(u8, key, "writableEnvFiles")) {
            if (std.mem.eql(u8, value, "true")) return self.fail(error.Locked, "writableEnvFiles is locked to false");
            self.doc.setWritableEnvFilesFalse(self.allocator) catch |err| return mapCodecErr(err);
            self.markDirty();
            self.clearError();
            return;
        }
        if (!std.mem.eql(u8, key, "cpus") and !std.mem.eql(u8, key, "memory") and
            !std.mem.eql(u8, key, "skills") and !std.mem.eql(u8, key, "profile") and
            !std.mem.eql(u8, key, "pullPolicy") and !std.mem.eql(u8, key, "template") and
            !std.mem.eql(u8, key, "fuse"))
        {
            return self.fail(error.InvalidOption, "unknown sandbox option");
        }
        const trimmed = std.mem.trim(u8, value, " \t");
        if (trimmed.len == 0 or
            (std.mem.eql(u8, key, "cpus") and std.mem.eql(u8, trimmed, "0")) or
            (std.mem.eql(u8, key, "skills") and std.mem.eql(u8, trimmed, "off-unset")))
        {
            self.removeSandboxOption(key);
            self.markDirty();
            self.clearError();
            return;
        }
        if (std.mem.eql(u8, key, "cpus")) {
            if (trimmed[0] < '1' or trimmed[0] > '9') return self.fail(error.InvalidCpus, "cpus must be a positive integer or 0");
            for (trimmed) |ch| {
                if (!std.ascii.isDigit(ch)) return self.fail(error.InvalidCpus, "cpus must be a positive integer or 0");
            }
            _ = std.fmt.parseInt(u64, trimmed, 10) catch return self.fail(error.InvalidCpus, "cpus must be a positive integer or 0");
        } else if (std.mem.eql(u8, key, "memory")) {
            if (!validMemorySyntax(trimmed)) return self.fail(error.InvalidMemory, "invalid memory unit (use e.g. 512m, 4g, 8g)");
        } else if (std.mem.eql(u8, key, "skills")) {
            if (!std.mem.eql(u8, trimmed, "off") and !std.mem.eql(u8, trimmed, "readonly") and !std.mem.eql(u8, trimmed, "readwrite")) {
                return self.fail(error.InvalidOption, "skills must be off, readonly, or readwrite");
            }
        } else if (std.mem.eql(u8, key, "profile")) {
            if (!validProfile(trimmed)) return self.fail(error.InvalidProfile, "invalid policy profile name");
        } else if (std.mem.eql(u8, key, "pullPolicy")) {
            if (!std.mem.eql(u8, trimmed, "default") and !std.mem.eql(u8, trimmed, "always") and
                !std.mem.eql(u8, trimmed, "missing") and !std.mem.eql(u8, trimmed, "never"))
            {
                return self.fail(error.InvalidPullPolicy, "pullPolicy must be default, always, missing, or never");
            }
        } else if (std.mem.eql(u8, key, "template")) {
            security.input.validateHostPath(trimmed) catch return self.fail(error.InvalidTemplateImage, "invalid template image");
            for (trimmed) |ch| {
                if (ch <= 0x20 or ch >= 0x7f) return self.fail(error.InvalidTemplateImage, "invalid template image");
            }
        } else if (std.mem.eql(u8, key, "fuse")) {
            if (!std.mem.eql(u8, trimmed, "true") and !std.mem.eql(u8, trimmed, "false")) {
                return self.fail(error.InvalidOption, "fuse must be true or false");
            }
        }
        self.doc.setSandboxOption(self.allocator, key, trimmed) catch |err| return mapCodecErr(err);
        self.markDirty();
        self.clearError();
    }

    fn removeSandboxOption(self: *EditorModel, key: []const u8) void {
        const root_map = mappingMut(&self.doc.root) orelse return;
        const options = mappingGetMut(root_map, "sandboxOptions") orelse return;
        const options_map = mappingMut(options) orelse return;
        _ = removeMappingKey(self.allocator, options_map, key);
        if (options_map.pairs.items.len == 0) _ = removeMappingKey(self.allocator, root_map, "sandboxOptions");
    }

    pub fn cycleSkillsMode(self: *EditorModel) Error!void {
        try self.cycleSkillsModeDirection(true);
    }

    pub fn cycleSkillsModeDirection(self: *EditorModel, forward: bool) Error!void {
        const cur = self.optionValue("skills") orelse "off";
        const next = if (forward) (if (std.mem.eql(u8, cur, "off"))
            "readonly"
        else if (std.mem.eql(u8, cur, "readonly"))
            "readwrite"
        else
            "off") else (if (std.mem.eql(u8, cur, "off"))
            "readwrite"
        else if (std.mem.eql(u8, cur, "readwrite"))
            "readonly"
        else
            "off");
        try self.setOptionValue("skills", next);
    }

    pub fn cyclePullPolicy(self: *EditorModel) Error!void {
        try self.cyclePullPolicyDirection(true);
    }

    pub fn cyclePullPolicyDirection(self: *EditorModel, forward: bool) Error!void {
        const cur = self.optionValue("pullPolicy") orelse "default";
        const next = if (forward) (if (std.mem.eql(u8, cur, "default"))
            "always"
        else if (std.mem.eql(u8, cur, "always"))
            "missing"
        else if (std.mem.eql(u8, cur, "missing"))
            "never"
        else
            "default") else (if (std.mem.eql(u8, cur, "default"))
            "never"
        else if (std.mem.eql(u8, cur, "never"))
            "missing"
        else if (std.mem.eql(u8, cur, "missing"))
            "always"
        else
            "default");
        try self.setOptionValue("pullPolicy", next);
    }

    pub fn toggleFuse(self: *EditorModel) Error!void {
        const cur = self.optionValue("fuse") orelse "false";
        try self.setOptionValue("fuse", if (std.mem.eql(u8, cur, "true")) "false" else "true");
    }

    pub fn toggleWorkspaceClone(self: *EditorModel) Error!void {
        try self.setWorkspaceClone(!self.workspaceClone());
    }

    fn validateEnvName(key: []const u8) bool {
        if (key.len == 0 or key.len > 128) return false;
        if (!(std.ascii.isAlphabetic(key[0]) or key[0] == '_')) return false;
        for (key[1..]) |ch| {
            if (!(std.ascii.isAlphanumeric(ch) or ch == '_')) return false;
        }
        return true;
    }

    /// @implements(FLD-EDT-001.I4#720e816e)
    pub fn addEnvVar(self: *EditorModel, key: []const u8, value: []const u8) Error!void {
        if (!validateEnvName(key)) return self.fail(error.InvalidEnvKey, "invalid env key (use [A-Za-z_][A-Za-z0-9_]*)");
        if (containsEnvControl(value)) return self.fail(error.InvalidSecret, "invalid env value");
        self.doc.setEnvVar(self.allocator, key, value) catch |err| return mapCodecErr(err);
        self.markDirty();
        self.clearError();
    }

    fn containsEnvControl(value: []const u8) bool {
        var i: usize = 0;
        while (i < value.len) : (i += 1) {
            const b = value[i];
            if (b < 0x20 or b == 0x7f) return true;
            if (b == 0xC2 and i + 1 < value.len) {
                const next = value[i + 1];
                if (next >= 0x80 and next <= 0x9F) return true;
            }
        }
        return false;
    }

    pub fn removeEnvVar(self: *EditorModel, key: []const u8) void {
        const root_map = mappingMut(&self.doc.root) orelse return;
        const env_val = mappingGetMut(root_map, "env") orelse return;
        const env_map = mappingMut(env_val) orelse return;
        _ = removeMappingKey(self.allocator, env_map, key);
        if (env_map.pairs.items.len == 0) _ = removeMappingKey(self.allocator, root_map, "env");
        self.markDirty();
    }

    fn validPortNumber(value: []const u8) ?u16 {
        if (value.len == 0) return null;
        for (value) |ch| {
            if (!std.ascii.isDigit(ch)) return null;
        }
        const n = std.fmt.parseInt(u16, value, 10) catch return null;
        if (n == 0) return null;
        return n;
    }

    /// @implements(FLD-EDT-001.I4#720e816e)
    pub fn addPort(self: *EditorModel, sandbox_port: []const u8, host_port: ?[]const u8, host_ip: ?[]const u8, protocol: ?[]const u8) Error!void {
        if (validPortNumber(sandbox_port) == null) return self.fail(error.InvalidPort, "sandbox port must be 1..65535");
        var host_norm: ?[]u8 = null;
        defer if (host_norm) |h| self.allocator.free(h);
        if (host_port) |hp| {
            if (hp.len > 0) {
                if (validPortNumber(hp) == null) return self.fail(error.InvalidPort, "host port must be 1..65535");
                host_norm = self.allocator.dupe(u8, hp) catch return error.OutOfMemory;
            }
        }
        var ip_norm: ?[]u8 = null;
        defer if (ip_norm) |ip| self.allocator.free(ip);
        if (host_ip) |ip| {
            if (ip.len > 0) {
                security.input.validateHostname(ip) catch return self.fail(error.InvalidPort, "invalid port hostIP");
                ip_norm = self.allocator.dupe(u8, ip) catch return error.OutOfMemory;
            }
        }
        var proto_norm: ?[]u8 = null;
        defer if (proto_norm) |p| self.allocator.free(p);
        if (protocol) |proto| {
            if (proto.len > 0) {
                if (!std.ascii.eqlIgnoreCase(proto, "tcp") and !std.ascii.eqlIgnoreCase(proto, "udp")) {
                    return self.fail(error.InvalidPort, "protocol must be tcp or udp");
                }
                proto_norm = self.allocator.dupe(u8, proto) catch return error.OutOfMemory;
            }
        }
        const existing = self.ports(self.allocator) catch |err| return err;
        defer {
            for (existing) |*p| p.deinit(self.allocator);
            if (existing.len > 0) self.allocator.free(existing);
        }
        const new_list = self.allocator.alloc(yaml_codec.PortMapping, existing.len + 1) catch return error.OutOfMemory;
        for (existing, 0..) |p, i| new_list[i] = p;
        new_list[existing.len] = .{
            .sandbox = self.allocator.dupe(u8, sandbox_port) catch {
                self.allocator.free(new_list);
                return error.OutOfMemory;
            },
            .host = if (host_norm) |h| self.allocator.dupe(u8, h) catch {
                self.allocator.free(new_list[existing.len].sandbox);
                self.allocator.free(new_list);
                return error.OutOfMemory;
            } else null,
            .host_ip = if (ip_norm) |ip| self.allocator.dupe(u8, ip) catch {
                self.allocator.free(new_list[existing.len].sandbox);
                if (new_list[existing.len].host) |h| self.allocator.free(h);
                self.allocator.free(new_list);
                return error.OutOfMemory;
            } else null,
            .protocol = if (proto_norm) |p| self.allocator.dupe(u8, p) catch {
                self.allocator.free(new_list[existing.len].sandbox);
                if (new_list[existing.len].host) |h| self.allocator.free(h);
                if (new_list[existing.len].host_ip) |ip| self.allocator.free(ip);
                self.allocator.free(new_list);
                return error.OutOfMemory;
            } else null,
        };
        defer {
            new_list[existing.len].deinit(self.allocator);
            self.allocator.free(new_list);
        }
        self.doc.setPorts(self.allocator, new_list) catch |err| return mapCodecErr(err);
        self.markDirty();
        self.clearError();
    }

    pub fn removePort(self: *EditorModel, index: usize) void {
        const list = self.ports(self.allocator) catch return;
        defer {
            for (list) |*p| p.deinit(self.allocator);
            if (list.len > 0) self.allocator.free(list);
        }
        if (index >= list.len) return;
        var next: std.ArrayList(yaml_codec.PortMapping) = .empty;
        defer next.deinit(self.allocator);
        defer for (next.items) |*p| p.deinit(self.allocator);
        for (list, 0..) |p, i| {
            if (i == index) continue;
            const sandbox_copy = self.allocator.dupe(u8, p.sandbox) catch return;
            const host_copy: ?[]u8 = if (p.host) |h| self.allocator.dupe(u8, h) catch {
                self.allocator.free(sandbox_copy);
                return;
            } else null;
            const ip_copy: ?[]u8 = if (p.host_ip) |ip| self.allocator.dupe(u8, ip) catch {
                self.allocator.free(sandbox_copy);
                if (host_copy) |h| self.allocator.free(h);
                return;
            } else null;
            const proto_copy: ?[]u8 = if (p.protocol) |pr| self.allocator.dupe(u8, pr) catch {
                self.allocator.free(sandbox_copy);
                if (host_copy) |h| self.allocator.free(h);
                if (ip_copy) |x| self.allocator.free(x);
                return;
            } else null;
            next.append(self.allocator, .{
                .sandbox = sandbox_copy,
                .host = host_copy,
                .host_ip = ip_copy,
                .protocol = proto_copy,
            }) catch {
                self.allocator.free(sandbox_copy);
                if (host_copy) |h| self.allocator.free(h);
                if (ip_copy) |x| self.allocator.free(x);
                if (proto_copy) |x| self.allocator.free(x);
                return;
            };
        }
        self.doc.setPorts(self.allocator, next.items) catch return;
        self.markDirty();
        self.clearError();
    }

    /// @implements(FLD-EDT-001.I4#720e816e)
    pub fn addKit(self: *EditorModel, source: []const u8) Error!void {
        if (source.len == 0) return self.fail(error.InvalidOption, "kit source is required");
        security.input.validateHostPath(source) catch return self.fail(error.InvalidOption, "invalid kit source");
        for (source) |ch| {
            if (ch < 0x20 or ch == 0x7f) return self.fail(error.InvalidOption, "invalid kit source");
        }
        const existing = self.kits(self.allocator) catch |err| return err;
        defer {
            for (existing) |*k| k.deinit(self.allocator);
            if (existing.len > 0) self.allocator.free(existing);
        }
        const new_list = self.allocator.alloc(yaml_codec.Kit, existing.len + 1) catch return error.OutOfMemory;
        for (existing, 0..) |k, i| new_list[i] = k;
        new_list[existing.len] = .{ .source = self.allocator.dupe(u8, source) catch {
            self.allocator.free(new_list);
            return error.OutOfMemory;
        } };
        defer {
            new_list[existing.len].deinit(self.allocator);
            self.allocator.free(new_list);
        }
        self.doc.setKits(self.allocator, new_list) catch |err| return mapCodecErr(err);
        self.markDirty();
        self.clearError();
    }

    pub fn removeKit(self: *EditorModel, index: usize) void {
        const list = self.kits(self.allocator) catch return;
        defer {
            for (list) |*k| k.deinit(self.allocator);
            if (list.len > 0) self.allocator.free(list);
        }
        if (index >= list.len) return;
        var next: std.ArrayList(yaml_codec.Kit) = .empty;
        defer next.deinit(self.allocator);
        defer for (next.items) |*k| k.deinit(self.allocator);
        for (list, 0..) |k, i| {
            if (i == index) continue;
            const source_copy = self.allocator.dupe(u8, k.source) catch return;
            next.append(self.allocator, .{ .source = source_copy }) catch {
                self.allocator.free(source_copy);
                return;
            };
        }
        self.doc.setKits(self.allocator, next.items) catch return;
        self.markDirty();
        self.clearError();
    }

    pub fn resolveRefreshPolicy(input: []const u8) Error![]const u8 {
        if (input.len == 0) return "55m";
        if (std.mem.eql(u8, input, "on-demand")) return "on-demand";
        if (input.len < 2) return error.InvalidRefresh;
        const unit = input[input.len - 1];
        if (unit != 's' and unit != 'm' and unit != 'h') return error.InvalidRefresh;
        const digits = input[0 .. input.len - 1];
        if (digits[0] < '1' or digits[0] > '9') return error.InvalidRefresh;
        for (digits) |c| {
            if (!std.ascii.isDigit(c)) return error.InvalidRefresh;
        }
        return input;
    }

    fn pathWithin(path: []const u8, root: []const u8) bool {
        const p = if (path.len > 1) std.mem.trimEnd(u8, path, "/") else path;
        const r = if (root.len > 1) std.mem.trimEnd(u8, root, "/") else root;
        if (r.len == 1 and r[0] == '/') return p.len >= 1 and p[0] == '/';
        if (p.len == r.len) return std.mem.eql(u8, p, r);
        return p.len > r.len and std.mem.startsWith(u8, p, r) and p[r.len] == '/';
    }

    fn localBaseDir(self: *const EditorModel, allocator: std.mem.Allocator) Error![]u8 {
        var cwd_buf: [max_path_bytes]u8 = undefined;
        const cwd_len = std.Io.Dir.cwd().realPath(self.io, &cwd_buf) catch 0;
        const cwd_real = if (cwd_len > 0) cwd_buf[0..cwd_len] else "/";
        const dir = std.fs.path.dirname(self.local_path) orelse ".";
        if (std.fs.path.isAbsolute(dir)) {
            return std.fs.path.resolveAlloc(allocator, &.{dir}) catch error.OutOfMemory;
        }
        return std.fs.path.resolveAlloc(allocator, &.{ cwd_real, dir }) catch error.OutOfMemory;
    }

    fn checkOutsideWritableMounts(self: *const EditorModel, command_token: []const u8, normalized: []const u8, real_exec: []const u8) Error!void {
        const base = self.localBaseDir(self.allocator) catch return error.OutOfMemory;
        defer self.allocator.free(base);
        const primary = self.workspacePath();
        if (self.checkMountContainment(primary, base, command_token, real_exec)) return error.CommandInsideWritableMount;
        const local_mounts = self.doc.additionalWorkspaces(self.allocator) catch return;
        defer {
            for (local_mounts) |*m| m.deinit(self.allocator);
            if (local_mounts.len > 0) self.allocator.free(local_mounts);
        }
        for (local_mounts) |mount| {
            if (mount.read_only) continue;
            if (self.checkMountContainment(mount.path, base, command_token, real_exec)) return error.CommandInsideWritableMount;
        }
        if (self.inherited_doc) |*tdoc| {
            const inherited = tdoc.additionalWorkspaces(self.allocator) catch return;
            defer {
                for (inherited) |*m| m.deinit(self.allocator);
                if (inherited.len > 0) self.allocator.free(inherited);
            }
            for (inherited) |mount| {
                if (mount.read_only) continue;
                if (self.checkMountContainment(mount.path, base, command_token, real_exec)) return error.CommandInsideWritableMount;
            }
        }
        _ = normalized;
    }

    fn checkMountContainment(self: *const EditorModel, mount_path: []const u8, base: []const u8, token: []const u8, real_exec: []const u8) bool {
        const mount_abs = if (std.fs.path.isAbsolute(mount_path))
            std.fs.path.resolveAlloc(self.allocator, &.{mount_path}) catch return false
        else
            std.fs.path.resolveAlloc(self.allocator, &.{ base, mount_path }) catch return false;
        defer self.allocator.free(mount_abs);
        if (pathWithin(token, mount_abs) or pathWithin(real_exec, mount_abs)) return true;
        var mount_real_buf: [max_path_bytes]u8 = undefined;
        const mount_real_len = if (std.fs.path.isAbsolute(mount_abs))
            std.Io.Dir.realPathFileAbsolute(self.io, mount_abs, &mount_real_buf) catch 0
        else
            std.Io.Dir.cwd().realPathFile(self.io, mount_abs, &mount_real_buf) catch 0;
        if (mount_real_len > 0) {
            const mount_real = mount_real_buf[0..mount_real_len];
            if (pathWithin(token, mount_real) or pathWithin(real_exec, mount_real)) return true;
        }
        // Also resolve dirname(real_exec) for symlinked parent defenses.
        if (std.fs.path.dirname(real_exec)) |dir| {
            var dir_buf: [max_path_bytes]u8 = undefined;
            const len = std.Io.Dir.realPathFileAbsolute(self.io, dir, &dir_buf) catch 0;
            if (len > 0 and pathWithin(dir_buf[0..len], mount_abs)) return true;
        }
        return false;
    }

    /// Validates a command-secret command with CRT-MGT-001 executable/containment rules.
    /// @implements(FLD-EDT-001.I4#720e816e)
    pub fn validateCommandString(self: *const EditorModel, command: []const u8) Error!void {
        if (command.len == 0) return error.InvalidCommand;
        const first = command[0];
        if (first == ' ' or first == '\t' or first == '\n' or first == '\r' or first == 0x0b or first == 0x0c) return error.CommandLeadingWhitespace;
        security.input.validateHostPath(command) catch return error.InvalidCommand;
        if (std.mem.indexOfAny(u8, command, ";|&$`<>()") != null or std.mem.indexOfAny(u8, command, "\r\n") != null) return error.CommandShellMetacharacter;
        var token_end: usize = command.len;
        for (command, 0..) |ch, i| {
            if (ch == ' ' or ch == '\t' or ch == '\n' or ch == '\r' or ch == 0x0b or ch == 0x0c) {
                token_end = i;
                break;
            }
        }
        const token = command[0..token_end];
        if (token.len == 0) return error.InvalidCommand;
        if (token[0] != '/') return error.CommandNotAbsolute;
        security.input.validateExecutable(token) catch return error.InvalidCommand;
        const norm = std.fs.path.resolveAlloc(self.allocator, &.{token}) catch return error.OutOfMemory;
        defer self.allocator.free(norm);
        var real_buf: [max_path_bytes]u8 = undefined;
        const real_len = std.Io.Dir.realPathFileAbsolute(self.io, token, &real_buf) catch return error.CommandNotExecutable;
        const real_path = real_buf[0..real_len];
        const stat = std.Io.Dir.cwd().statFile(self.io, real_path, .{}) catch return error.CommandNotExecutable;
        if (stat.kind != .file) return error.CommandNotExecutable;
        if ((stat.permissions.toMode() & 0o111) == 0) return error.CommandNotExecutable;
        var z_buf: [max_path_bytes + 1]u8 = undefined;
        if (real_len >= z_buf.len) return error.CommandNotExecutable;
        @memcpy(z_buf[0..real_len], real_path);
        z_buf[real_len] = 0;
        if (std.c.access(z_buf[0..real_len :0].ptr, std.posix.X_OK) != 0) return error.CommandNotExecutable;
        try self.checkOutsideWritableMounts(token, norm, real_path);
    }

    /// @implements(FLD-EDT-001.I4#720e816e)
    pub fn addCommandSecret(self: *EditorModel, service: []const u8, command: []const u8, refresh_input: []const u8) Error!void {
        security.input.validateServiceName(service) catch return self.fail(error.InvalidService, "invalid secret service name");
        self.validateCommandString(command) catch |err| switch (err) {
            error.CommandLeadingWhitespace => return self.fail(error.CommandLeadingWhitespace, "invalid command: leading whitespace"),
            error.CommandShellMetacharacter => return self.fail(error.CommandShellMetacharacter, "invalid command: shell metacharacter"),
            error.CommandNotAbsolute => return self.fail(error.CommandNotAbsolute, "invalid command: executable must be an absolute path"),
            error.CommandNotExecutable => return self.fail(error.CommandNotExecutable, "invalid command: target is not an executable regular file"),
            error.CommandInsideWritableMount => return self.fail(error.CommandInsideWritableMount, "invalid command: executable lies inside a writable sandbox mount"),
            else => return self.fail(error.InvalidCommand, "invalid command"),
        };
        const refresh = resolveRefreshPolicy(refresh_input) catch return self.fail(error.InvalidRefresh, "invalid refresh policy");
        self.doc.upsertCommandSecret(self.allocator, service, command, refresh) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return self.fail(error.InvalidSecret, "invalid command secret"),
        };
        self.markDirty();
        self.clearError();
    }

    /// @implements(FLD-EDT-001.I4#720e816e)
    pub fn addRefSecret(self: *EditorModel, service: []const u8, ref: []const u8) Error!void {
        security.input.validateServiceName(service) catch return self.fail(error.InvalidService, "invalid secret service name");
        if (ref.len == 0) return self.fail(error.InvalidSecret, "secret ref is required");
        security.input.validateHostPath(ref) catch return self.fail(error.InvalidSecret, "invalid secret ref");
        self.doc.upsertRefSecret(self.allocator, service, ref) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return self.fail(error.InvalidSecret, "invalid secret ref"),
        };
        self.markDirty();
        self.clearError();
    }

    pub fn removeSecret(self: *EditorModel, service: []const u8) bool {
        const removed = self.doc.removeSecret(self.allocator, service) catch return false;
        if (removed) {
            self.markDirty();
            self.clearError();
        }
        return removed;
    }

    /// @implements(FLD-EDT-001.I4#720e816e)
    pub fn addMcpServer(self: *EditorModel, server_name: []const u8, command: ?[]const u8, url: ?[]const u8) Error!void {
        if (server_name.len == 0) return self.fail(error.InvalidMcp, "MCP server name is required");
        security.input.validateHostPath(server_name) catch return self.fail(error.InvalidMcp, "invalid MCP server name");
        const has_cmd = command != null and command.?.len > 0;
        const has_url = url != null and url.?.len > 0;
        if (has_cmd == has_url) return self.fail(error.InvalidMcp, "MCP server requires either command or url");
        if (has_cmd) {
            security.input.validateHostPath(command.?) catch return self.fail(error.InvalidMcp, "invalid MCP command");
            if (std.mem.indexOfAny(u8, command.?, ";|&$`<>()\r\n") != null) return self.fail(error.InvalidMcp, "invalid MCP command");
        }
        if (has_url) {
            const u = url.?;
            if (!std.mem.startsWith(u8, u, "http://") and !std.mem.startsWith(u8, u, "https://")) {
                return self.fail(error.InvalidMcp, "MCP url must use http:// or https://");
            }
            security.input.validateHostPath(u) catch return self.fail(error.InvalidMcp, "invalid MCP url");
        }
        const existing = self.mcpServers(self.allocator) catch |err| return err;
        defer {
            for (existing) |*s| s.deinit(self.allocator);
            if (existing.len > 0) self.allocator.free(existing);
        }
        const new_list = self.allocator.alloc(yaml_codec.McpServer, existing.len + 1) catch return error.OutOfMemory;
        for (existing, 0..) |s, i| new_list[i] = s;
        const name_copy = self.allocator.dupe(u8, server_name) catch {
            self.allocator.free(new_list);
            return error.OutOfMemory;
        };
        const cmd_copy: ?[]u8 = if (has_cmd) self.allocator.dupe(u8, command.?) catch {
            self.allocator.free(name_copy);
            self.allocator.free(new_list);
            return error.OutOfMemory;
        } else null;
        const url_copy: ?[]u8 = if (has_url) self.allocator.dupe(u8, url.?) catch {
            self.allocator.free(name_copy);
            if (cmd_copy) |c| self.allocator.free(c);
            self.allocator.free(new_list);
            return error.OutOfMemory;
        } else null;
        new_list[existing.len] = .{ .name = name_copy, .command = cmd_copy, .url = url_copy };
        defer {
            new_list[existing.len].deinit(self.allocator);
            self.allocator.free(new_list);
        }
        self.doc.setMcpServers(self.allocator, new_list) catch |err| return mapCodecErr(err);
        self.markDirty();
        self.clearError();
    }

    pub fn removeMcpServer(self: *EditorModel, index: usize) void {
        const list = self.mcpServers(self.allocator) catch return;
        defer {
            for (list) |*s| s.deinit(self.allocator);
            if (list.len > 0) self.allocator.free(list);
        }
        if (index >= list.len) return;
        var next: std.ArrayList(yaml_codec.McpServer) = .empty;
        defer next.deinit(self.allocator);
        defer for (next.items) |*s| s.deinit(self.allocator);
        for (list, 0..) |s, i| {
            if (i == index) continue;
            const name_copy = self.allocator.dupe(u8, s.name) catch return;
            const cmd_copy: ?[]u8 = if (s.command) |c| self.allocator.dupe(u8, c) catch {
                self.allocator.free(name_copy);
                return;
            } else null;
            const url_copy: ?[]u8 = if (s.url) |u| self.allocator.dupe(u8, u) catch {
                self.allocator.free(name_copy);
                if (cmd_copy) |c| self.allocator.free(c);
                return;
            } else null;
            next.append(self.allocator, .{ .name = name_copy, .command = cmd_copy, .url = url_copy }) catch {
                self.allocator.free(name_copy);
                if (cmd_copy) |c| self.allocator.free(c);
                if (url_copy) |u| self.allocator.free(u);
                return;
            };
        }
        self.doc.setMcpServers(self.allocator, next.items) catch return;
        self.markDirty();
        self.clearError();
    }

    // ------------------------------------------------------------------
    // Template link and mounts
    // ------------------------------------------------------------------

    /// Links an existing templates-dir filename in override mode.
    pub fn linkTemplate(self: *EditorModel, filename: []const u8) Error!void {
        yaml_codec.validateTemplateFilename(filename) catch return self.fail(error.InvalidTemplate, "invalid template filename");
        if (self.templates_dir == null) return self.fail(error.InvalidTemplate, "templates directory is not configured");
        const new_template_name = self.allocator.dupe(u8, filename) catch return error.OutOfMemory;
        self.sidecar.setTemplate(self.allocator, filename) catch |err| {
            self.allocator.free(new_template_name);
            if (err == error.OutOfMemory) return error.OutOfMemory;
            return self.fail(error.InvalidTemplate, "invalid template filename");
        };
        if (self.template_name) |old| self.allocator.free(old);
        self.template_name = new_template_name;
        self.template_mode = .override;
        self.doc.clearTemplate(self.allocator);
        self.loadInherited() catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {},
        };
        self.markDirty();
        self.clearError();
    }

    /// Converts override mode to standalone copy by materializing inherited
    /// template sections locally, then removing the template link.
    pub fn unlinkTemplateToCopy(self: *EditorModel) Error!void {
        if (self.inherited_doc) |*tdoc| {
            const inherited_bytes = tdoc.serialize(self.allocator) catch |err| return mapCodecErr(err);
            defer self.allocator.free(inherited_bytes);
            var merged = yaml_codec.Document.parse(self.allocator, inherited_bytes) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return self.fail(error.MalformedYaml, "inherited template is malformed"),
            };
            var merged_owned = true;
            defer if (merged_owned) merged.deinit(self.allocator);
            merged.mergeOverlay(self.allocator, &self.doc) catch |err| return mapCodecErr(err);
            merged.clearTemplate(self.allocator);
            self.doc.deinit(self.allocator);
            self.doc = merged;
            merged_owned = false;
        }
        self.sidecar.clearTemplate(self.allocator);
        if (self.template_name) |old| self.allocator.free(old);
        self.template_name = null;
        self.template_mode = .standalone;
        if (self.inherited_doc) |*d| {
            d.deinit(self.allocator);
            self.inherited_doc = null;
        }
        if (self.inherited_sidecar) |*s| {
            s.deinit(self.allocator);
            self.inherited_sidecar = null;
        }
        self.markDirty();
        self.clearError();
    }

    pub fn toggleTemplateMode(self: *EditorModel) Error!void {
        switch (self.template_mode) {
            .override => try self.unlinkTemplateToCopy(),
            .standalone => {
                if (self.templates_dir == null) return self.fail(error.TemplateUnavailable, "templates directory is not configured");
                const tdir = self.templates_dir.?;
                var discovery = templates.discover(self.allocator, self.io, tdir, "") catch return error.TemplateUnavailable;
                defer discovery.deinit(self.allocator);
                var chosen: ?[]const u8 = null;
                for (discovery.items) |item| {
                    if (item.kind == .template_dir) {
                        const filename = item.filename orelse item.display_name;
                        chosen = self.allocator.dupe(u8, filename) catch return error.OutOfMemory;
                        break;
                    }
                }
                defer if (chosen) |c| self.allocator.free(c);
                if (chosen) |filename| {
                    try self.linkTemplate(filename);
                    // linkTemplate failed validation would have left previous state; mark still dirty.
                    self.markDirty();
                } else {
                    return self.fail(error.TemplateUnavailable, "no templates available to link");
                }
            },
        }
    }

    fn setMounts(self: *EditorModel, mount_list: []const yaml_codec.Mount) Error!void {
        const root_map = mappingMut(&self.doc.root) orelse return error.MalformedYaml;
        if (mount_list.len == 0) {
            _ = removeMappingKey(self.allocator, root_map, "additionalWorkspaces");
            return;
        }
        var seq = newSequence(self.allocator) catch return error.OutOfMemory;
        var seq_owned = true;
        errdefer if (seq_owned) seq.deinit(self.allocator);
        for (mount_list) |mount| {
            var item = newMapping(self.allocator) catch return error.OutOfMemory;
            var item_owned = true;
            defer if (item_owned) item.deinit(self.allocator);
            try setMapString(self.allocator, &item.mapping, "path", mount.path);
            if (mount.target) |t| {
                if (t.len > 0) try setMapString(self.allocator, &item.mapping, "target", t);
            }
            if (mount.read_only) try setMapBool(self.allocator, &item.mapping, "readOnly", true);
            seq.sequence.items.append(self.allocator, item) catch return error.OutOfMemory;
            item_owned = false;
        }
        seq_owned = false;
        try setMapOwned(self.allocator, root_map, "additionalWorkspaces", seq);
    }

    fn resolveExistingOrLexical(self: *EditorModel, allocator: std.mem.Allocator, raw: []const u8) Error![]u8 {
        const base = try self.localBaseDir(allocator);
        defer allocator.free(base);
        const abs = if (std.fs.path.isAbsolute(raw))
            (std.fs.path.resolveAlloc(allocator, &.{raw}) catch return error.OutOfMemory)
        else
            (std.fs.path.resolveAlloc(allocator, &.{ base, raw }) catch return error.OutOfMemory);
        errdefer allocator.free(abs);
        var buf: [max_path_bytes]u8 = undefined;
        const len = if (std.fs.path.isAbsolute(abs))
            std.Io.Dir.realPathFileAbsolute(self.io, abs, &buf) catch 0
        else
            std.Io.Dir.cwd().realPathFile(self.io, abs, &buf) catch 0;
        if (len > 0) {
            const out = allocator.dupe(u8, buf[0..len]) catch return error.OutOfMemory;
            allocator.free(abs);
            return out;
        }
        return abs;
    }

    fn writableMountEnclosesCommandSecret(self: *EditorModel, mount_path: []const u8) Error!bool {
        const base = self.localBaseDir(self.allocator) catch return error.OutOfMemory;
        defer self.allocator.free(base);
        const mount_abs = if (std.fs.path.isAbsolute(mount_path))
            std.fs.path.resolveAlloc(self.allocator, &.{mount_path}) catch return error.OutOfMemory
        else
            std.fs.path.resolveAlloc(self.allocator, &.{ base, mount_path }) catch return error.OutOfMemory;
        defer self.allocator.free(mount_abs);
        var mount_real_buf: [max_path_bytes]u8 = undefined;
        const mlen = if (std.fs.path.isAbsolute(mount_abs))
            std.Io.Dir.realPathFileAbsolute(self.io, mount_abs, &mount_real_buf) catch 0
        else
            std.Io.Dir.cwd().realPathFile(self.io, mount_abs, &mount_real_buf) catch 0;
        const mount_real: ?[]const u8 = if (mlen > 0) mount_real_buf[0..mlen] else null;

        const secret_items = self.doc.listCommandSecrets(self.allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return false,
        };
        defer {
            for (secret_items) |*s| s.deinit(self.allocator);
            if (secret_items.len > 0) self.allocator.free(secret_items);
        }
        for (secret_items) |secret| {
            const token = commandToken(secret.command);
            if (token.len == 0) continue;
            if (self.candidateInMount(token, mount_abs, mount_real)) return true;
        }
        if (self.inherited_doc) |*tdoc| {
            const inherited = tdoc.listCommandSecrets(self.allocator) catch return false;
            defer {
                for (inherited) |*s| s.deinit(self.allocator);
                if (inherited.len > 0) self.allocator.free(inherited);
            }
            for (inherited) |secret| {
                const token = commandToken(secret.command);
                if (token.len == 0) continue;
                if (self.candidateInMount(token, mount_abs, mount_real)) return true;
            }
        }
        return false;
    }

    fn candidateInMount(self: *const EditorModel, candidate: []const u8, mount_abs: []const u8, mount_real: ?[]const u8) bool {
        if (pathWithin(candidate, mount_abs)) return true;
        if (mount_real) |real| {
            if (pathWithin(candidate, real)) return true;
        }
        const norm = std.fs.path.resolveAlloc(self.allocator, &.{candidate}) catch return false;
        defer self.allocator.free(norm);
        if (pathWithin(norm, mount_abs)) return true;
        if (mount_real) |real| {
            if (pathWithin(norm, real)) return true;
        }
        var buf: [max_path_bytes]u8 = undefined;
        const len = if (std.fs.path.isAbsolute(candidate))
            std.Io.Dir.realPathFileAbsolute(self.io, candidate, &buf) catch 0
        else
            std.Io.Dir.cwd().realPathFile(self.io, candidate, &buf) catch 0;
        if (len > 0) {
            if (pathWithin(buf[0..len], mount_abs)) return true;
            if (mount_real) |real| {
                if (pathWithin(buf[0..len], real)) return true;
            }
        }
        if (std.fs.path.dirname(norm)) |dir| {
            const dlen = std.Io.Dir.realPathFileAbsolute(self.io, dir, &buf) catch 0;
            if (dlen > 0) {
                if (pathWithin(buf[0..dlen], mount_abs)) return true;
                if (mount_real) |real| {
                    if (pathWithin(buf[0..dlen], real)) return true;
                }
            }
        }
        return false;
    }

    /// @implements(FLD-EDT-001.I4#720e816e)
    pub fn addMount(self: *EditorModel, path_input: []const u8, target: ?[]const u8, read_only: bool) Error!void {
        security.input.validateCliFolderMountHostPath(path_input) catch return self.fail(error.InvalidMount, "invalid host path");
        const canonical = self.resolveExistingOrLexical(self.allocator, path_input) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return self.fail(error.InvalidMount, "host path does not exist"),
        };
        defer self.allocator.free(canonical);
        security.input.validateCliFolderMountHostPath(canonical) catch return self.fail(error.InvalidMount, "invalid host path");
        var target_clean: ?[]const u8 = null;
        if (target) |t| {
            if (t.len > 0) {
                security.input.validateContainerTargetPath(t) catch return self.fail(error.InvalidMount, "invalid container target path");
                target_clean = t;
            }
        }
        const existing = self.mounts(self.allocator) catch |err| return err;
        defer {
            for (existing) |*m| m.deinit(self.allocator);
            if (existing.len > 0) self.allocator.free(existing);
        }
        for (existing) |m| {
            if (std.mem.eql(u8, m.path, canonical)) return self.fail(error.InvalidMount, "duplicate mount");
            if (target_clean) |t| {
                if (m.target) |mt| {
                    if (mt.len > 0 and std.mem.eql(u8, mt, t)) return self.fail(error.InvalidMount, "duplicate container target");
                }
            }
        }
        if (!read_only) {
            const encloses = self.writableMountEnclosesCommandSecret(canonical) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return self.fail(error.InvalidCommand, "could not verify command secret enclosure"),
            };
            if (encloses) return self.fail(error.CommandInsideWritableMount, "writable mount encloses a declared command secret executable");
        }
        const new_list = self.allocator.alloc(yaml_codec.Mount, existing.len + 1) catch return error.OutOfMemory;
        for (existing, 0..) |m, i| new_list[i] = m;
        const path_copy = self.allocator.dupe(u8, canonical) catch {
            self.allocator.free(new_list);
            return error.OutOfMemory;
        };
        const target_copy: ?[]u8 = if (target_clean) |t| self.allocator.dupe(u8, t) catch {
            self.allocator.free(path_copy);
            self.allocator.free(new_list);
            return error.OutOfMemory;
        } else null;
        new_list[existing.len] = .{ .path = path_copy, .target = target_copy, .read_only = read_only };
        defer {
            new_list[existing.len].deinit(self.allocator);
            self.allocator.free(new_list);
        }
        self.setMounts(new_list) catch |err| return err;
        self.markDirty();
        self.clearError();
    }

    pub fn editMount(self: *EditorModel, index: usize, path_input: []const u8, target: ?[]const u8, read_only: bool) Error!void {
        const existing = self.mounts(self.allocator) catch |err| return err;
        defer {
            for (existing) |*m| m.deinit(self.allocator);
            if (existing.len > 0) self.allocator.free(existing);
        }
        if (index >= existing.len) return self.fail(error.InvalidMount, "mount not found");
        security.input.validateCliFolderMountHostPath(path_input) catch return self.fail(error.InvalidMount, "invalid host path");
        const canonical = self.resolveExistingOrLexical(self.allocator, path_input) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return self.fail(error.InvalidMount, "host path does not exist"),
        };
        defer self.allocator.free(canonical);
        security.input.validateCliFolderMountHostPath(canonical) catch return self.fail(error.InvalidMount, "invalid host path");
        var target_clean: ?[]const u8 = null;
        if (target) |t| {
            if (t.len > 0) {
                security.input.validateContainerTargetPath(t) catch return self.fail(error.InvalidMount, "invalid container target path");
                target_clean = t;
            }
        }
        for (existing, 0..) |m, i| {
            if (i == index) continue;
            if (std.mem.eql(u8, m.path, canonical)) return self.fail(error.InvalidMount, "duplicate mount");
            if (target_clean) |t| {
                if (m.target) |mt| {
                    if (mt.len > 0 and std.mem.eql(u8, mt, t)) return self.fail(error.InvalidMount, "duplicate container target");
                }
            }
        }
        if (!read_only) {
            const encloses = self.writableMountEnclosesCommandSecret(canonical) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return self.fail(error.InvalidCommand, "could not verify command secret enclosure"),
            };
            if (encloses) return self.fail(error.CommandInsideWritableMount, "writable mount encloses a declared command secret executable");
        }
        const new_list = self.allocator.alloc(yaml_codec.Mount, existing.len) catch return error.OutOfMemory;
        var filled: usize = 0;
        defer {
            for (new_list[0..filled]) |*m| m.deinit(self.allocator);
            self.allocator.free(new_list);
        }
        for (existing, 0..) |m, i| {
            const path_copy = if (i == index)
                self.allocator.dupe(u8, canonical) catch return error.OutOfMemory
            else
                self.allocator.dupe(u8, m.path) catch return error.OutOfMemory;
            const target_copy: ?[]u8 = if (i == index)
                (if (target_clean) |t| (self.allocator.dupe(u8, t) catch {
                    self.allocator.free(path_copy);
                    return error.OutOfMemory;
                }) else null)
            else
                (if (m.target) |t| (self.allocator.dupe(u8, t) catch {
                    self.allocator.free(path_copy);
                    return error.OutOfMemory;
                }) else null);
            new_list[filled] = .{
                .path = path_copy,
                .target = target_copy,
                .read_only = if (i == index) read_only else m.read_only,
            };
            filled += 1;
        }
        self.setMounts(new_list) catch |err| return err;
        self.markDirty();
        self.clearError();
    }

    pub fn toggleMountReadOnly(self: *EditorModel, index: usize) Error!void {
        const existing = self.mounts(self.allocator) catch |err| return err;
        defer {
            for (existing) |*m| m.deinit(self.allocator);
            if (existing.len > 0) self.allocator.free(existing);
        }
        if (index >= existing.len) return self.fail(error.InvalidMount, "mount not found");
        const mount = existing[index];
        if (mount.read_only) {
            const encloses = self.writableMountEnclosesCommandSecret(mount.path) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return self.fail(error.InvalidCommand, "could not verify command secret enclosure"),
            };
            if (encloses) return self.fail(error.CommandInsideWritableMount, "writable mount encloses a declared command secret executable");
        }
        const copy = self.allocator.alloc(yaml_codec.Mount, existing.len) catch return error.OutOfMemory;
        var filled: usize = 0;
        defer {
            for (copy[0..filled]) |*m| m.deinit(self.allocator);
            self.allocator.free(copy);
        }
        for (existing, 0..) |m, i| {
            const path_copy = self.allocator.dupe(u8, m.path) catch return error.OutOfMemory;
            const target_copy: ?[]u8 = if (m.target) |t| (self.allocator.dupe(u8, t) catch {
                self.allocator.free(path_copy);
                return error.OutOfMemory;
            }) else null;
            copy[filled] = .{
                .path = path_copy,
                .target = target_copy,
                .read_only = if (i == index) !m.read_only else m.read_only,
            };
            filled += 1;
        }
        self.setMounts(copy) catch |err| return err;
        self.markDirty();
        self.clearError();
    }

    pub fn removeMount(self: *EditorModel, index: usize) Error!void {
        const existing = self.mounts(self.allocator) catch |err| return err;
        defer {
            for (existing) |*m| m.deinit(self.allocator);
            if (existing.len > 0) self.allocator.free(existing);
        }
        if (index >= existing.len) return self.fail(error.InvalidMount, "mount not found");
        var next: std.ArrayList(yaml_codec.Mount) = .empty;
        defer next.deinit(self.allocator);
        defer for (next.items) |*m| m.deinit(self.allocator);
        for (existing, 0..) |m, i| {
            if (i == index) continue;
            const path_copy = self.allocator.dupe(u8, m.path) catch return error.OutOfMemory;
            const target_copy: ?[]u8 = if (m.target) |t| (self.allocator.dupe(u8, t) catch {
                self.allocator.free(path_copy);
                return error.OutOfMemory;
            }) else null;
            next.append(self.allocator, .{
                .path = path_copy,
                .target = target_copy,
                .read_only = m.read_only,
            }) catch {
                self.allocator.free(path_copy);
                if (target_copy) |t| self.allocator.free(t);
                return error.OutOfMemory;
            };
        }
        self.setMounts(next.items) catch |err| return err;
        self.markDirty();
        self.clearError();
    }

    // ------------------------------------------------------------------
    // Declarative policies (.perithek.yaml)
    // ------------------------------------------------------------------

    /// @implements(FLD-EDT-001.I4#720e816e)
    pub fn addPolicy(self: *EditorModel, decision: sidecar_mod.Decision, host: []const u8) Error!void {
        security.input.validateHostname(host) catch return self.fail(error.InvalidHost, "invalid host name");
        self.sidecar.policies.addRule(self.allocator, decision, host) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Conflict => return self.fail(error.Conflict, "host already declared with opposite decision"),
            error.DuplicateHost => return self.fail(error.DuplicateHost, "host already declared"),
            else => return self.fail(error.InvalidHost, "invalid host name"),
        };
        self.markDirty();
        self.clearError();
    }

    pub fn togglePolicy(self: *EditorModel, index: usize) Error!void {
        const total = self.sidecar.policies.total();
        if (index >= total) return self.fail(error.InvalidHost, "policy rule not found");
        if (index < self.sidecar.policies.allow.len) {
            const host = self.allocator.dupe(u8, self.sidecar.policies.allow[index]) catch return error.OutOfMemory;
            defer self.allocator.free(host);
            try self.removePolicyAt(.allow, index);
            self.sidecar.policies.addRule(self.allocator, .deny, host) catch |err| {
                self.sidecar.policies.addRule(self.allocator, .allow, host) catch |log_err| security.log.warn("failed to apply live allow policy rule", log_err);
                return switch (err) {
                    error.OutOfMemory => error.OutOfMemory,
                    else => error.InvalidHost,
                };
            };
        } else {
            const di = index - self.sidecar.policies.allow.len;
            const host = self.allocator.dupe(u8, self.sidecar.policies.deny[di]) catch return error.OutOfMemory;
            defer self.allocator.free(host);
            try self.removePolicyAt(.deny, di);
            self.sidecar.policies.addRule(self.allocator, .allow, host) catch |err| {
                self.sidecar.policies.addRule(self.allocator, .deny, host) catch |log_err| security.log.warn("failed to apply live deny policy rule", log_err);
                return switch (err) {
                    error.OutOfMemory => error.OutOfMemory,
                    else => error.InvalidHost,
                };
            };
        }
        self.markDirty();
        self.clearError();
    }

    pub fn removePolicy(self: *EditorModel, index: usize) bool {
        const total = self.sidecar.policies.total();
        if (index >= total) return false;
        if (index < self.sidecar.policies.allow.len) {
            self.removePolicyAt(.allow, index) catch return false;
        } else {
            self.removePolicyAt(.deny, index - self.sidecar.policies.allow.len) catch return false;
        }
        self.markDirty();
        self.clearError();
        return true;
    }

    fn removePolicyAt(self: *EditorModel, decision: sidecar_mod.Decision, index: usize) Error!void {
        const list = if (decision == .allow) &self.sidecar.policies.allow else &self.sidecar.policies.deny;
        if (index >= list.*.len) return;
        if (list.*.len == 1) {
            self.allocator.free(list.*[0]);
            self.allocator.free(list.*);
            list.* = &.{};
            return;
        }
        const new_len = list.*.len - 1;
        // Allocate the replacement slice before mutating so OOM leaves the
        // existing list intact with no duplicated or freed pointer.
        const shrunk = self.allocator.alloc([]u8, new_len) catch return error.OutOfMemory;
        var out_i: usize = 0;
        for (list.*, 0..) |host, i| {
            if (i == index) continue;
            shrunk[out_i] = host;
            out_i += 1;
        }
        self.allocator.free(list.*[index]);
        self.allocator.free(list.*);
        list.* = shrunk;
    }

    /// Imports active sandbox-scoped network rules from `SbxBackend` and merges
    /// them into local `.perithek.yaml` policies. Returns the number added.
    pub fn importPolicies(self: *EditorModel, backend: sandbox.backend.SbxBackend, sandbox_name: []const u8) Error!usize {
        var imported = sidecar_mod.importSandboxPolicies(self.allocator, backend, sandbox_name) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidSandbox => return self.fail(error.InvalidName, "invalid sandbox name"),
            else => return self.fail(error.InvalidHost, "failed to import live network rules"),
        };
        defer imported.deinit(self.allocator);
        var added: usize = 0;
        for (imported.allow) |host| {
            self.sidecar.policies.addRule(self.allocator, .allow, host) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => continue,
            };
            added += 1;
        }
        for (imported.deny) |host| {
            self.sidecar.policies.addRule(self.allocator, .deny, host) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => continue,
            };
            added += 1;
        }
        if (added > 0) self.markDirty();
        self.clearError();
        return added;
    }

    /// Saves both files and returns the change classification captured before save.
    pub fn saveForSession(self: *EditorModel) Error!ChangeKind {
        const change = self.changeKind();
        switch (change) {
            .policy_only => try self.saveSidecarOnly(),
            .creation, .none => try self.saveAll(),
        }
        return change;
    }
};

fn hasPrefixIgnoreCase(value: []const u8, prefix: []const u8) bool {
    if (value.len < prefix.len) return false;
    return std.ascii.eqlIgnoreCase(value[0..prefix.len], prefix);
}

fn effectivePolicySource(rule: *const sandbox.backend.PolicyRule) []const u8 {
    if (rule.id) |id| {
        if (std.ascii.eqlIgnoreCase(id, "default-deny-all")) return "sbx: default";
    }
    if (rule.policy_name) |name| {
        if (std.ascii.eqlIgnoreCase(name, "default-deny-all")) return "sbx: default";
    }
    if (rule.provenance) |prov| {
        if (prov.created_via) |via| {
            if (std.ascii.eqlIgnoreCase(via, "default")) return "sbx: default";
            if (std.ascii.eqlIgnoreCase(via, "provisioned")) return "sbx: kit";
        }
        if (prov.source) |src| {
            if (std.ascii.eqlIgnoreCase(src, "sandboxes")) return "sbx: kit";
        }
    }
    if (rule.policy_name) |name| {
        if (hasPrefixIgnoreCase(name, "kit:")) return "sbx: kit";
        if (hasPrefixIgnoreCase(name, "org:")) return "sbx: org";
    }
    if (rule.id) |id| {
        if (hasPrefixIgnoreCase(id, "kit:")) return "sbx: kit";
        if (hasPrefixIgnoreCase(id, "org:")) return "sbx: org";
    }
    if (rule.scope) |scope| {
        if (hasPrefixIgnoreCase(scope, "kit")) return "sbx: kit";
        if (hasPrefixIgnoreCase(scope, "org")) return "sbx: org";
        if (hasPrefixIgnoreCase(scope, "sandbox")) return "sbx: sandbox";
        if (hasPrefixIgnoreCase(scope, "global")) return "sbx: global";
    }
    if (rule.layer) |layer| {
        if (hasPrefixIgnoreCase(layer, "kit")) return "sbx: kit";
        if (hasPrefixIgnoreCase(layer, "org")) return "sbx: org";
    }
    return "sbx: global";
}

fn commandToken(source: []const u8) []const u8 {
    const trimmed = std.mem.trimStart(u8, source, " \t\r\n\x0b\x0c");
    var end: usize = 0;
    while (end < trimmed.len and trimmed[end] != ' ' and trimmed[end] != '\t' and trimmed[end] != '\n' and trimmed[end] != '\r' and trimmed[end] != 0x0b and trimmed[end] != 0x0c) end += 1;
    return trimmed[0..end];
}

const yaml_str_tag = "tag:yaml.org,2002:str";
const yaml_seq_tag = "tag:yaml.org,2002:seq";
const yaml_map_tag = "tag:yaml.org,2002:map";

fn mappingConst(value: *const yaml_codec.Value) ?*const yaml_codec.Mapping {
    return switch (value.*) {
        .mapping => |*m| m,
        else => null,
    };
}

fn mappingMut(value: *yaml_codec.Value) ?*yaml_codec.Mapping {
    return switch (value.*) {
        .mapping => |*m| m,
        else => null,
    };
}

fn mappingGetConst(map: *const yaml_codec.Mapping, key: []const u8) ?*const yaml_codec.Value {
    for (map.pairs.items) |*pair| {
        switch (pair.key) {
            .scalar => |s| if (std.mem.eql(u8, s.text, key)) return &pair.value,
            else => {},
        }
    }
    return null;
}

fn mappingGetMut(map: *yaml_codec.Mapping, key: []const u8) ?*yaml_codec.Value {
    for (map.pairs.items) |*pair| {
        switch (pair.key) {
            .scalar => |s| if (std.mem.eql(u8, s.text, key)) return &pair.value,
            else => {},
        }
    }
    return null;
}

fn removeMappingKey(allocator: std.mem.Allocator, map: *yaml_codec.Mapping, key: []const u8) bool {
    for (map.pairs.items, 0..) |*pair, idx| {
        const match = switch (pair.key) {
            .scalar => |s| std.mem.eql(u8, s.text, key),
            else => false,
        };
        if (!match) continue;
        var removed = map.pairs.orderedRemove(idx);
        removed.key.deinit(allocator);
        removed.value.deinit(allocator);
        return true;
    }
    return false;
}

fn newMapping(allocator: std.mem.Allocator) !yaml_codec.Value {
    const tag = allocator.dupeSentinel(u8, yaml_map_tag, 0) catch return error.OutOfMemory;
    return .{ .mapping = .{ .tag = tag } };
}

fn newSequence(allocator: std.mem.Allocator) !yaml_codec.Value {
    const tag = allocator.dupeSentinel(u8, yaml_seq_tag, 0) catch return error.OutOfMemory;
    return .{ .sequence = .{ .tag = tag } };
}

fn newScalar(allocator: std.mem.Allocator, text: []const u8, style: yaml_codec.ScalarStyle) !yaml_codec.Value {
    const copy = allocator.dupe(u8, text) catch return error.OutOfMemory;
    errdefer allocator.free(copy);
    const tag = allocator.dupeSentinel(u8, yaml_str_tag, 0) catch return error.OutOfMemory;
    return .{ .scalar = .{ .text = copy, .tag = tag, .style = style } };
}

fn setMapOwned(allocator: std.mem.Allocator, map: *yaml_codec.Mapping, key: []const u8, value: yaml_codec.Value) !void {
    var owned = value;
    errdefer owned.deinit(allocator);
    if (mappingGetMut(map, key)) |existing| {
        existing.deinit(allocator);
        existing.* = owned;
        return;
    }
    var key_value = try newScalar(allocator, key, .plain);
    errdefer key_value.deinit(allocator);
    map.pairs.append(allocator, .{ .key = key_value, .value = owned }) catch return error.OutOfMemory;
}

fn setMapString(allocator: std.mem.Allocator, map: *yaml_codec.Mapping, key: []const u8, value: []const u8) !void {
    try setMapOwned(allocator, map, key, try newScalar(allocator, value, .double_quoted));
}

fn setMapBool(allocator: std.mem.Allocator, map: *yaml_codec.Mapping, key: []const u8, value: bool) !void {
    try setMapOwned(allocator, map, key, try newScalar(allocator, if (value) "true" else "false", .plain));
}

// ============================================================================
// Tests
// ============================================================================

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectEqualStrings = std.testing.expectEqualStrings;
const expectError = std.testing.expectError;

fn testAbsPath(tmp: *std.testing.TmpDir, allocator: std.mem.Allocator, sub: []const u8) ![]u8 {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(std.testing.io, &buf);
    if (sub.len == 0) return allocator.dupe(u8, buf[0..n]);
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ buf[0..n], sub });
}

fn writeExec(dir: std.Io.Dir, sub: []const u8, data: []const u8) !void {
    try dir.writeFile(std.testing.io, .{ .sub_path = sub, .data = data });
    const path_z = try dir.realPathFileAlloc(std.testing.io, sub, std.testing.allocator);
    defer std.testing.allocator.free(path_z);
    if (std.c.chmod(path_z.ptr, 0o755) != 0) return error.ChmodFailed;
}

test "FLD-EDT-001.I1 loads existing local YAML, sidecar and legacy template, absent starts template init" {
    // @test(FLD-EDT-001.I1#97f8f911)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const missing = try testAbsPath(&tmp, allocator, "missing.yaml");
    defer allocator.free(missing);

    var absent = try EditorModel.init(allocator, std.testing.io, .{ .local_path = missing });
    defer absent.deinit();
    try expect(absent.needs_initialization);
    try expect(!absent.file_on_disk);
    try expect(!absent.isDirty());

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data =
        \\# perithek-template: team.yaml
        \\schemaVersion: 1
        \\name: api-dev
        \\agent: claude
        \\workspace:
        \\  path: .
        \\  clone: true
        \\kits:
        \\  - go
        \\sandboxOptions:
        \\  writableEnvFiles: true
        \\  memory: 4g
        \\
        ,
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".perithek.yaml",
        .data =
        \\schemaVersion: "1"
        \\policies:
        \\  allow:
        \\    - api.github.com
        \\
        ,
    });
    var model = try EditorModel.init(allocator, std.testing.io, .{ .local_path = local });
    defer model.deinit();
    try expect(model.file_on_disk);
    try expect(!model.needs_initialization);
    try expectEqualStrings("api-dev", model.name());
    try expectEqualStrings("claude", model.agent());
    try expect(model.workspaceClone());
    try expectEqualStrings("4g", model.optionValue("memory").?);
    try expectEqualStrings("false", model.optionValue("writableEnvFiles").?);
    try expectEqualStrings("team.yaml", model.templateName().?);
    try expectEqual(TemplateMode.override, model.template_mode);
    try expectEqual(@as(usize, 1), model.policies().allow.len);
    try expectEqualStrings("api.github.com", model.policies().allow[0]);
}

test "FLD-EDT-001.I4 validates every field mutation before commit" {
    // @test(FLD-EDT-001.I4#720e816e)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "ws");
    try tmp.dir.createDirPath(std.testing.io, "extra");
    try writeExec(tmp.dir, "ws/tool", "#!/bin/true\n");
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const ws = try testAbsPath(&tmp, allocator, "ws");
    defer allocator.free(ws);
    const extra = try testAbsPath(&tmp, allocator, "extra");
    defer allocator.free(extra);
    const tool = try testAbsPath(&tmp, allocator, "ws/tool");
    defer allocator.free(tool);
    var model = try EditorModel.init(allocator, std.testing.io, .{ .local_path = local });
    defer model.deinit();
    try model.setNameValue("valid-name");
    try model.setAgentValue("opencode");
    try model.setWorkspacePathValue(ws);

    try expectError(error.InvalidName, model.setNameValue("-bad"));
    try expectError(error.InvalidAgent, model.setAgentValue("bad name"));
    try expectError(error.InvalidWorkspacePath, model.setWorkspacePathValue("bad\x1bpath"));
    try expectError(error.InvalidMemory, model.setOptionValue("memory", "8gb"));
    try expectError(error.InvalidMemory, model.setOptionValue("memory", "zero"));
    try expectError(error.InvalidCpus, model.setOptionValue("cpus", "-1"));
    try expectError(error.Locked, model.setOptionValue("writableEnvFiles", "true"));
    try expectError(error.InvalidOption, model.setOptionValue("skills", "admin"));
    try expectError(error.InvalidPullPolicy, model.setOptionValue("pullPolicy", "sometimes"));
    try expectError(error.InvalidEnvKey, model.addEnvVar("1BAD", "x"));
    try expectError(error.InvalidPort, model.addPort("70000", null, null, null));
    try expectError(error.InvalidPort, model.addPort("8080", "0", null, "tcp"));
    try expectError(error.InvalidPort, model.addPort("8080", null, null, "icmp"));
    try expectError(error.InvalidService, model.addCommandSecret("Bad", tool, "5m"));
    try expectError(error.InvalidHost, model.addPolicy(.allow, "bad host"));
    try model.addPolicy(.allow, "api.github.com");
    try expectError(error.DuplicateHost, model.addPolicy(.allow, "api.github.com"));
    try expectError(error.Conflict, model.addPolicy(.deny, "api.github.com"));

    // Field values never committed on failed validation.
    try expectEqualStrings("valid-name", model.name());
    try expectEqualStrings("opencode", model.agent());
    try expect(model.optionValue("memory") == null);
    try expectEqualStrings("false", model.optionValue("writableEnvFiles").?);
    try expectEqual(@as(usize, 1), model.policies().allow.len);

    // Valid values commit and appear in the preview.
    try model.setOptionValue("cpus", "4");
    try model.setOptionValue("memory", "8g");
    try model.setOptionValue("skills", "readonly");
    try model.addPort("8080", "8080", null, "tcp");
    try model.addEnvVar("FOO", "bar");
    try model.addKit("org/kit:latest");
    try model.addRefSecret("api", "vault://api");
    try model.addMcpServer("local", "/usr/bin/true", null);
    const preview = try model.previewAlloc(allocator);
    defer allocator.free(preview);
    try expect(std.mem.indexOf(u8, preview, "cpus: 4") != null);
    try expect(std.mem.indexOf(u8, preview, "memory: 8g") != null);
    try expect(std.mem.indexOf(u8, preview, "writableEnvFiles: false") != null);
    try expect(std.mem.indexOf(u8, preview, "proxy.golang.org") == null);
    try model.addPolicy(.allow, "proxy.golang.org");
    const preview2 = try model.previewAlloc(allocator);
    defer allocator.free(preview2);
    try expect(std.mem.indexOf(u8, preview2, ".perithek.yaml") != null);
    try expect(std.mem.indexOf(u8, preview2, "proxy.golang.org") != null);

    // Command executable inside writable mount rejected.
    try model.addMount(extra, null, false);
    try expectError(error.CommandInsideWritableMount, model.addCommandSecret("svc", tool, "5m"));
}

test "FLD-EDT-001.I4 command secrets and writable mounts enforce executable containment" {
    // @test(FLD-EDT-001.I4#720e816e)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "ws");
    try tmp.dir.createDirPath(std.testing.io, "ro");
    try tmp.dir.createDirPath(std.testing.io, "outside");
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const ws = try testAbsPath(&tmp, allocator, "ws");
    defer allocator.free(ws);
    const ro = try testAbsPath(&tmp, allocator, "ro");
    defer allocator.free(ro);
    try writeExec(tmp.dir, "ws/tool", "#!/bin/true\n");
    try writeExec(tmp.dir, "outside/tool", "#!/bin/true\n");
    const inside = try testAbsPath(&tmp, allocator, "ws/tool");
    defer allocator.free(inside);
    const outside = try testAbsPath(&tmp, allocator, "outside/tool");
    defer allocator.free(outside);
    var model = try EditorModel.init(allocator, std.testing.io, .{ .local_path = local });
    defer model.deinit();
    try model.setWorkspacePathValue(ws);
    try expectError(error.CommandInsideWritableMount, model.addCommandSecret("svc", inside, "5m"));
    try model.addCommandSecret("svc", outside, "5m");
    try model.addMount(ro, null, true);
    // read-only mount does not block executable inside it
    try model.setWorkspacePathValue(ro);
    try model.addCommandSecret("svc2", inside, "5m");
    try expectError(error.CommandShellMetacharacter, model.addCommandSecret("svc3", "/usr/bin/true;id", "5m"));
    try expectError(error.InvalidRefresh, model.addCommandSecret("svc3", outside, "0m"));
}

test "FLD-EDT-001.S1 FLD-EDT-001.S2 FLD-EDT-001.S4 live preview and atomic save preserve unrelated sections" {
    // @test(FLD-EDT-001.S1#bc3c541a)
    // @test(FLD-EDT-001.S2#7d9fe26c)
    // @test(FLD-EDT-001.S4#715b28c2)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/go.yaml",
        .data = "schemaVersion: 1\nagent: claude\nworkspace: .\nkits:\n  - go\n",
    });
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);

    var discovery = try templates.discover(allocator, std.testing.io, templates_dir, "");
    defer discovery.deinit(allocator);
    const candidate = &discovery.items[0];
    var absent = try EditorModel.init(allocator, std.testing.io, .{ .local_path = local, .templates_dir = templates_dir });
    defer absent.deinit();
    try expect(absent.needs_initialization);
    var model = try EditorModel.initFromCandidate(allocator, std.testing.io, .{ .local_path = local, .templates_dir = templates_dir }, candidate, .copy, "claude", null, "app");
    defer model.deinit();
    try model.setNameValue("api-dev");
    try model.setOptionValue("skills", "readonly");
    try model.addPolicy(.allow, "proxy.golang.org");
    const preview = try model.previewAlloc(allocator);
    defer allocator.free(preview);
    try expect(std.mem.indexOf(u8, preview, "api-dev") != null);
    try expect(std.mem.indexOf(u8, preview, "skills: readonly") != null);
    try expect(std.mem.indexOf(u8, preview, "proxy.golang.org") != null);
    try model.saveAll();
    const saved_local = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(saved_local);
    try expect(std.mem.indexOf(u8, saved_local, "api-dev") != null);
    try expect(std.mem.indexOf(u8, saved_local, "writableEnvFiles: false") != null);
    try expect(std.mem.indexOf(u8, saved_local, "policies") == null);
    try expect(std.mem.indexOf(u8, saved_local, "# perithek-template") == null);
    const saved_side = try tmp.dir.readFileAlloc(std.testing.io, ".perithek.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(saved_side);
    try expect(std.mem.indexOf(u8, saved_side, "proxy.golang.org") != null);

    // S2: existing file with lifecycle and kits preserved on memory/port update.
    const existing_local =
        \\schemaVersion: 1
        \\name: api-dev
        \\agent: claude
        \\workspace: .
        \\lifecycle:
        \\  postStart:
        \\    - echo hi
        \\kits:
        \\  - go
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = existing_local });
    var existing = try EditorModel.init(allocator, std.testing.io, .{ .local_path = local });
    defer existing.deinit();
    try existing.setOptionValue("memory", "8g");
    try existing.addPort("8080", "8080", null, "tcp");
    try expectEqual(ChangeKind.creation, existing.changeKind());
    try existing.saveAll();
    const updated = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(updated);
    try expect(std.mem.indexOf(u8, updated, "lifecycle:") != null);
    try expect(std.mem.indexOf(u8, updated, "echo hi") != null);
    try expect(std.mem.indexOf(u8, updated, "kits:") != null);
    try expect(std.mem.indexOf(u8, updated, "memory: 8g") != null);
    try expect(std.mem.indexOf(u8, updated, "sandbox: \"8080\"") != null or std.mem.indexOf(u8, updated, "sandbox: 8080") != null);

    // S4: policy-only change writes sidecar only and leaves local untouched.
    const before_local = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(before_local);
    try existing.addPolicy(.allow, "api.openai.com");
    try expectEqual(ChangeKind.policy_only, existing.changeKind());
    _ = try existing.saveForSession();
    const after_local = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(after_local);
    try expectEqualStrings(before_local, after_local);
}

test "FLD-EDT-001.E1 FLD-EDT-001.E2 malformed YAML and atomic save faults leave files intact" {
    // @test(FLD-EDT-001.E1#db227b9e)
    // @test(FLD-EDT-001.E2#3b6a7874)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const malformed = "schemaVersion: 1\nname: [unclosed\n";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "bad.yaml", .data = malformed });
    const bad = try testAbsPath(&tmp, allocator, "bad.yaml");
    defer allocator.free(bad);
    try expectError(error.MalformedYaml, EditorModel.init(allocator, std.testing.io, .{ .local_path = bad }));

    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const original = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });
    var model = try EditorModel.init(allocator, std.testing.io, .{ .local_path = local, .write_hooks = .{ .fault = .rename } });
    defer model.deinit();
    try model.setOptionValue("cpus", "4");
    try expectError(error.WriteFailed, model.saveAll());
    const after = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(after);
    try expectEqualStrings(original, after);
    try expectError(error.FileNotFound, tmp.dir.access(std.testing.io, ".perithek.yaml", .{}));
}

test "FLD-EDT-001.I5 I6 extends truncation and standalone conversion materializes inherited sections" {
    // @test(FLD-EDT-001.I5#66dcc409)
    // @test(FLD-EDT-001.I6#9d74e9d5)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/go.yaml",
        .data = "schemaVersion: 1\nagent: claude\nworkspace: .\nkits:\n  - go\nlifecycle:\n  postStart:\n    - echo tpl\n",
    });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    var discovery = try templates.discover(allocator, std.testing.io, templates_dir, "");
    defer discovery.deinit(allocator);
    var model = try EditorModel.initFromCandidate(allocator, std.testing.io, .{ .local_path = local, .templates_dir = templates_dir }, &discovery.items[0], .override, "claude", null, "app");
    defer model.deinit();
    try expectEqual(TemplateMode.override, model.template_mode);
    try model.unlinkTemplateToCopy();
    try expectEqual(TemplateMode.standalone, model.template_mode);
    try expect(model.sidecar.template == null);
    const preview = try model.previewAlloc(allocator);
    defer allocator.free(preview);
    try expect(std.mem.indexOf(u8, preview, "echo tpl") != null);
    try expect(std.mem.indexOf(u8, preview, "kits:") != null);
}

test "FLD-EDT-001 OOM: model init, mutations, preview and save are allocation-failure safe" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "ws");
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const ws = try testAbsPath(&tmp, allocator, "ws");
    defer allocator.free(ws);
    const Runner = struct {
        fn run(a: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, path: []const u8, workspace: []const u8) !void {
            try dir.writeFile(io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
            dir.deleteFile(io, ".perithek.yaml") catch {};
            var model = try EditorModel.init(a, io, .{ .local_path = path });
            defer model.deinit();
            try model.setOptionValue("memory", "8g");
            try model.addPolicy(.allow, "proxy.golang.org");
            try model.addMount(workspace, null, true);
            const preview = try model.previewAlloc(a);
            defer a.free(preview);
            try model.saveAll();
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Runner.run, .{ std.testing.io, tmp.dir, local, ws });
}

test "FLD-EDT-001.I8 template link change is classified as creation while policy-only stays policy_only" {
    // @test(FLD-EDT-001.I8#a099d713)
    // @test(FLD-EDT-001.I6#9d74e9d5)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/go.yaml", .data = "schemaVersion: 1\nagent: claude\nworkspace: .\nkits:\n  - go\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/py.yaml", .data = "schemaVersion: 1\nagent: claude\nworkspace: .\nkits:\n  - py\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const tdir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(tdir);
    var model = try EditorModel.init(allocator, std.testing.io, .{ .local_path = local, .templates_dir = tdir });
    defer model.deinit();
    try expectEqual(ChangeKind.none, model.changeKind());
    try model.linkTemplate("go.yaml");
    try expectEqual(ChangeKind.creation, model.changeKind());
    try model.saveAll();
    try expectEqual(ChangeKind.none, model.changeKind());
    try model.linkTemplate("py.yaml");
    try expectEqual(ChangeKind.creation, model.changeKind());
    try model.unlinkTemplateToCopy();
    try expectEqual(ChangeKind.creation, model.changeKind());
    try model.saveAll();
    try model.addPolicy(.allow, "api.openai.com");
    try expectEqual(ChangeKind.policy_only, model.changeKind());
}

test "FLD-EDT-001.I3 cycleSkillsMode cycles off -> readonly -> readwrite -> off" {
    // @test(FLD-EDT-001.I3#899e9392)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    var model = try EditorModel.init(allocator, std.testing.io, .{ .local_path = local });
    defer model.deinit();
    try model.cycleSkillsMode();
    try expectEqualStrings("readonly", model.optionValue("skills").?);
    try model.cycleSkillsMode();
    try expectEqualStrings("readwrite", model.optionValue("skills").?);
    try model.cycleSkillsMode();
    try expectEqualStrings("off", model.optionValue("skills").?);
}

test "FLD-EDT-001 OOM: mount, port, kit, mcp, policy removers and toggles are allocation-failure safe" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "m1");
    try tmp.dir.createDirPath(std.testing.io, "m2");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".perithek.yaml",
        .data = "schemaVersion: \"1\"\npolicies:\n  allow:\n    - one.example.com\n    - two.example.com\n  deny:\n    - three.example.com\n    - four.example.com\n",
    });
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const m1 = try testAbsPath(&tmp, allocator, "m1");
    defer allocator.free(m1);
    const m2 = try testAbsPath(&tmp, allocator, "m2");
    defer allocator.free(m2);
    const fixture = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\name: demo
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\  - path: {s}
        \\ports:
        \\  - sandbox: "8080"
        \\    host: "8080"
        \\    protocol: tcp
        \\  - sandbox: "9090"
        \\    protocol: udp
        \\kits:
        \\  - go
        \\  - node
        \\mcp:
        \\  servers:
        \\    - name: one
        \\      command: /usr/bin/true
        \\    - name: two
        \\      command: /usr/bin/true
        \\
    , .{ m1, m2 });
    defer allocator.free(fixture);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = fixture });
    const Runner = struct {
        fn run(a: std.mem.Allocator, io: std.Io, path: []const u8) !void {
            var model = try EditorModel.init(a, io, .{ .local_path = path });
            defer model.deinit();
            try model.editMount(0, path[0..std.mem.lastIndexOfScalar(u8, path, '/').?], null, false);
            try model.toggleMountReadOnly(0);
            try model.removeMount(0);
            model.removePort(0);
            {
                const ports = model.ports(a) catch |err| return err;
                defer {
                    for (ports) |*p| p.deinit(a);
                    if (ports.len > 0) a.free(ports);
                }
                if (ports.len != 1) return error.OutOfMemory;
            }
            model.removeKit(0);
            {
                const kits = model.kits(a) catch |err| return err;
                defer {
                    for (kits) |*k| k.deinit(a);
                    if (kits.len > 0) a.free(kits);
                }
                if (kits.len != 1) return error.OutOfMemory;
            }
            model.removeMcpServer(0);
            {
                const servers = model.mcpServers(a) catch |err| return err;
                defer {
                    for (servers) |*s| s.deinit(a);
                    if (servers.len > 0) a.free(servers);
                }
                if (servers.len != 1) return error.OutOfMemory;
            }
            if (!model.removePolicy(0)) return error.OutOfMemory;
            try model.togglePolicy(0);
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Runner.run, .{ std.testing.io, local });
}

test "FLD-EDT-001 OOM: absent template candidate model is allocation-failure safe" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/go.yaml", .data = "schemaVersion: 1\nagent: claude\nworkspace: .\nkits:\n  - go\n" });
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const tdir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(tdir);
    const Runner = struct {
        fn run(a: std.mem.Allocator, io: std.Io, path: []const u8, templates_dir: []const u8) !void {
            var discovery = try templates.discover(a, io, templates_dir, "");
            defer discovery.deinit(a);
            var model = try EditorModel.initFromCandidate(a, io, .{ .local_path = path, .templates_dir = templates_dir }, &discovery.items[0], .copy, "claude", null, "app");
            defer model.deinit();
            try model.setNameValue("api-dev");
            const preview = try model.previewAlloc(a);
            defer a.free(preview);
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Runner.run, .{ std.testing.io, local, tdir });
}

test "FLD-EDT-001.I3 TUI-NAV-001.I8 cycles skills mode and pull policy backward" {
    // @test(FLD-EDT-001.I3#899e9392)
    // @test(TUI-NAV-001.I8#020bb9bb)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    var model = try EditorModel.init(allocator, std.testing.io, .{ .local_path = local });
    defer model.deinit();

    try model.cycleSkillsModeDirection(false);
    try expectEqualStrings("readwrite", model.optionValue("skills").?);
    try model.cycleSkillsModeDirection(false);
    try expectEqualStrings("readonly", model.optionValue("skills").?);
    try model.cycleSkillsModeDirection(false);
    try expectEqualStrings("off", model.optionValue("skills").?);
    try model.cycleSkillsMode();
    try expectEqualStrings("readonly", model.optionValue("skills").?);
    try model.cycleSkillsModeDirection(false);
    try expectEqualStrings("off", model.optionValue("skills").?);

    try model.cyclePullPolicyDirection(false);
    try expectEqualStrings("never", model.optionValue("pullPolicy").?);
    try model.cyclePullPolicyDirection(false);
    try expectEqualStrings("missing", model.optionValue("pullPolicy").?);
    try model.cyclePullPolicyDirection(false);
    try expectEqualStrings("always", model.optionValue("pullPolicy").?);
    try model.cyclePullPolicyDirection(false);
    try expectEqualStrings("default", model.optionValue("pullPolicy").?);
    try model.cyclePullPolicy();
    try expectEqualStrings("always", model.optionValue("pullPolicy").?);
    try model.cyclePullPolicyDirection(false);
    try expectEqualStrings("default", model.optionValue("pullPolicy").?);
}

test "REVIEW-BUG folders EditorModel.linkTemplate double-frees template_name on OOM" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/a.yaml", .data = "schemaVersion: 1\nagent: claude\nworkspace: .\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/b.yaml", .data = "schemaVersion: 1\nagent: claude\nworkspace: .\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = ".perithek.yaml", .data = "schemaVersion: \"1\"\ntemplate: \"a.yaml\"\n" });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const Runner = struct {
        fn run(a: std.mem.Allocator, lp: []const u8, td: []const u8) !void {
            var model = EditorModel.init(a, std.testing.io, .{ .local_path = lp, .templates_dir = td }) catch |err| return err;
            defer model.deinit();
            model.linkTemplate("b.yaml") catch |err| return err;
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Runner.run, .{ local_path, templates_dir });
}

test "REVIEW-BUG folders EditorModel setWorkspacePathValue bypasses command-secret containment" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "ws");
    try tmp.dir.createDirPath(std.testing.io, "outside");
    try writeExec(tmp.dir, "outside/tool", "#!/bin/true\n");
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const ws = try testAbsPath(&tmp, allocator, "ws");
    defer allocator.free(ws);
    const outside_tool = try testAbsPath(&tmp, allocator, "outside/tool");
    defer allocator.free(outside_tool);
    const root = try testAbsPath(&tmp, allocator, "");
    defer allocator.free(root);
    var model = try EditorModel.init(allocator, std.testing.io, .{ .local_path = local_path });
    defer model.deinit();
    try model.setWorkspacePathValue(ws);
    try model.addCommandSecret("svc", outside_tool, "5m");
    try std.testing.expectError(error.CommandInsideWritableMount, model.setWorkspacePathValue(root));
}

test "REVIEW-BUG folders EditorModel.editMount skips canonical host path validation" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "safe");
    try tmp.dir.createDirPath(std.testing.io, "bad:name");
    try tmp.dir.symLink(std.testing.io, "bad:name", "link", .{});
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const safe = try testAbsPath(&tmp, allocator, "safe");
    defer allocator.free(safe);
    const link = try testAbsPath(&tmp, allocator, "link");
    defer allocator.free(link);
    var model = try EditorModel.init(allocator, std.testing.io, .{ .local_path = local_path });
    defer model.deinit();
    try model.addMount(safe, null, true);
    try std.testing.expectError(error.InvalidMount, model.addMount(link, null, true));
    try std.testing.expectError(error.InvalidMount, model.editMount(0, link, null, true));
}

test "REVIEW-BUG folders EditorModel addEnvVar rejects valid empty and dash-leading values" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var model = try EditorModel.init(allocator, std.testing.io, .{ .local_path = local_path });
    defer model.deinit();
    try model.addEnvVar("EMPTY", "");
    try model.addEnvVar("FLAG", "-x");
}

test "REVIEW-BUG folders EditorModel loadInherited keeps stale template state when new template has no sidecar" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/a.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/a.perithek.yaml", .data = "schemaVersion: \"1\"\npolicies:\n  allow:\n    - a.example.com\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/b.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    var model = try EditorModel.init(allocator, std.testing.io, .{ .local_path = local_path, .templates_dir = templates_dir });
    defer model.deinit();
    try model.linkTemplate("a.yaml");
    try std.testing.expect(model.inheritedPolicies() != null);
    try model.linkTemplate("b.yaml");
    try std.testing.expect(model.inheritedPolicies() == null);
}

test "REVIEW-BUG folders EditorModel.init reports invalid schema as OutOfMemory" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\nports: bad\n",
    });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    if (EditorModel.init(allocator, std.testing.io, .{ .local_path = local_path })) |model_const| {
        var model = model_const;
        model.deinit();
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.InvalidPort, err);
    }
}
