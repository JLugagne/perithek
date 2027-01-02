const std = @import("std");
const builtin = @import("builtin");
const security = @import("security");
const sandbox = @import("sandbox");
const skills = @import("skills");
const terminal = @import("terminal");
const tui = @import("tui");
const vaxis = @import("vaxis");
const editor_model = @import("editor_model.zig");
const sidecar_mod = @import("sidecar.zig");
const templates = @import("templates.zig");
const recreate = @import("recreate.zig");

const max_path_bytes: usize = std.fs.max_path_bytes;
const EditorModel = editor_model.EditorModel;

/// Normalized key events consumed by the WYSIWYG editor dialog.
pub const Key = union(enum) {
    up,
    down,
    left,
    right,
    page_up,
    page_down,
    tab,
    backtab,
    escape,
    enter,
    backspace,
    char: u8,
    ctrl_p,
    ctrl_s,
    ctrl_r,
    ctrl_q,
    ctrl_u,
    ctrl_d,
};

/// Modal layers inside the editor.
pub const Layer = enum {
    template_init,
    editor,
    input_form,
    profile_picker,
    unsaved_guard,
    recreation_confirm,
    policy_confirm,
    recreating,
    recovery_error,
    skills_overlay,
};

/// Explicit error set for editor dialog operations.
pub const Error = error{
    OutOfMemory,
    ExplicitHostUserActionRequired,
    MalformedYaml,
    InvalidSidecar,
    InvalidTemplate,
    ReadFailed,
    TemplateSelectionFailed,
};

const FormKind = enum {
    text,
    env,
    port,
    kit,
    secret_command,
    secret_ref,
    mcp,
    mount,
    policy,
};

const TextTarget = enum {
    name,
    agent,
    workspace_path,
    cpus,
    memory,
    profile,
    template_image,
};

const EditorForm = struct {
    kind: FormKind = .text,
    target: TextTarget = .name,
    field: usize = 0,
    bufs: [4][512]u8 = @splat(@splat(0)),
    lens: [4]usize = @splat(0),
    edit_index: ?usize = null,
    read_only: bool = true,
    decision: sidecar_mod.Decision = .allow,

    fn text(self: *const EditorForm, index: usize) []const u8 {
        if (index >= self.bufs.len) return "";
        return self.bufs[index][0..self.lens[index]];
    }

    fn setText(self: *EditorForm, index: usize, value: []const u8) void {
        if (index >= self.bufs.len) return;
        const n = @min(value.len, self.bufs[index].len);
        @memcpy(self.bufs[index][0..n], value[0..n]);
        self.lens[index] = n;
    }

    fn reset(self: *EditorForm) void {
        self.* = .{};
    }

    fn fieldCount(self: *const EditorForm) usize {
        return switch (self.kind) {
            .text, .kit, .policy => 1,
            .env, .secret_ref => 2,
            .secret_command, .mcp, .mount => 3,
            .port => 4,
        };
    }

    fn advance(self: *EditorForm) void {
        const count = self.fieldCount();
        if (count == 0) return;
        if (self.kind == .port and self.field + 1 < count) {
            self.field += 1;
        } else if (self.field + 1 < count) {
            self.field += 1;
        } else {
            self.field = 0;
        }
    }

    fn retreat(self: *EditorForm) void {
        const count = self.fieldCount();
        if (count == 0) return;
        self.field = if (self.field == 0) count - 1 else self.field - 1;
    }

    fn appendChar(self: *EditorForm, ch: u8) error{TooLong}!void {
        if (self.kind == .mount and self.field == 2) return;
        if (self.field >= self.lens.len) return;
        if (self.lens[self.field] >= self.bufs[self.field].len) return error.TooLong;
        self.bufs[self.field][self.lens[self.field]] = ch;
        self.lens[self.field] += 1;
    }

    fn backspace(self: *EditorForm) void {
        if (self.kind == .mount and self.field == 2) return;
        if (self.field >= self.lens.len) return;
        if (self.lens[self.field] > 0) {
            self.lens[self.field] -= 1;
            self.bufs[self.field][self.lens[self.field]] = 0;
        }
    }
};

/// Options for constructing a WYSIWYG editor dialog/controller.
pub const Options = struct {
    io: std.Io,
    local_path: []const u8 = "./sbxenv.yaml",
    templates_dir: ?[]const u8 = null,
    home: []const u8 = "",
    agents: []const []const u8 = &.{},
    cli_agent: ?[]const u8 = null,
    cli_name: ?[]const u8 = null,
    workdir_basename: []const u8 = "",
    write_hooks: sidecar_mod.Hooks = .{},
    backend: ?sandbox.backend.SbxBackend = null,
    sandbox_name: []const u8 = "",
    session_mode: bool = false,
};

/// WYSIWYG editor controller with template initialization, structured forms,
/// validation guard, and live-session recreation/policy-sync routing.
/// @implements(FLD-EDT-001#63498bbe)
/// @implements(FLD-EDT-002#809650dc)
/// @implements(FLD-EDT-001.I2#8fe2699d)
/// @implements(FLD-EDT-001.I3#899e9392)
/// @implements(FLD-EDT-001.I7#d471c32a)
/// @implements(FLD-EDT-001.I8#a099d713)
/// @implements(FLD-EDT-001.I9#cf3ad5cb)
/// @implements(FLD-EDT-001.E1#db227b9e)
/// @implements(SEC-AUT-001.I1#84559aa1)
pub const EditorDialog = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    model: EditorModel,
    layer: Layer = .editor,
    session_mode: bool = false,
    close_requested: bool = false,
    run_requested: bool = false,
    close_after_save: bool = false,
    form: EditorForm = .{},
    template_discovery: ?templates.Discovery = null,
    template_selected: usize = 0,
    template_mode: templates.Mode = .copy,
    home: []u8 = &.{},
    default_agent: []u8 = &.{},
    cli_agent: ?[]u8 = null,
    cli_name: ?[]u8 = null,
    workdir_basename: []u8 = &.{},
    backend: ?sandbox.backend.SbxBackend = null,
    local_backend: sandbox.cli_adapter.CliSbxBackend,
    sandbox_name: []u8 = &.{},
    policy_profiles: [][]u8 = &.{},
    profiles_loaded: bool = false,
    profile_picker_index: usize = 0,
    network_loaded: bool = false,
    skills_dialog: ?skills.dialog.SkillsDialog = null,
    skills_renderer: ?skills.dialog.SkillsDialogRenderer = null,
    recreate_state: recreate.State,
    write_hooks: sidecar_mod.Hooks = .{},
    visible_rows: usize = 1,
    preview_line_count: usize = 0,
    renderer: ?EditorDialogRenderer = null,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, options: Options) Error!EditorDialog {
        const model = EditorModel.init(allocator, io, .{
            .local_path = options.local_path,
            .templates_dir = options.templates_dir,
            .write_hooks = options.write_hooks,
            .sandbox_name = options.sandbox_name,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.MalformedYaml => return error.MalformedYaml,
            error.InvalidSidecar => return error.InvalidSidecar,
            error.InvalidTemplate => return error.InvalidTemplate,
            error.ReadFailed => return error.ReadFailed,
            else => return error.ReadFailed,
        };
        return initWithModel(allocator, io, model, options);
    }

    pub fn initWithModel(
        allocator: std.mem.Allocator,
        io: std.Io,
        model_in: EditorModel,
        options: Options,
    ) Error!EditorDialog {
        const model = model_in;
        var self = EditorDialog{
            .allocator = allocator,
            .io = io,
            .model = model,
            .session_mode = options.session_mode,
            .backend = options.backend,
            .local_backend = sandbox.cli_adapter.CliSbxBackend.init(io, .{}),
            .recreate_state = recreate.State.init(allocator),
            .write_hooks = options.write_hooks,
            .template_mode = if (options.templates_dir != null) .override else .copy,
        };
        errdefer self.deinit();
        self.home = allocator.dupe(u8, options.home) catch return error.OutOfMemory;
        const default_agent_text = if (options.cli_agent) |a|
            a
        else if (options.agents.len > 0)
            options.agents[0]
        else if (model.agent().len > 0)
            model.agent()
        else
            "claude";
        self.default_agent = allocator.dupe(u8, default_agent_text) catch return error.OutOfMemory;
        self.workdir_basename = allocator.dupe(u8, options.workdir_basename) catch return error.OutOfMemory;
        if (options.cli_agent) |a| self.cli_agent = allocator.dupe(u8, a) catch return error.OutOfMemory;
        if (options.cli_name) |n| self.cli_name = allocator.dupe(u8, n) catch return error.OutOfMemory;
        var derived_name = sandbox.naming.ResolvedName{};
        const resolved_sandbox_name = if (options.sandbox_name.len > 0)
            options.sandbox_name
        else if (model.name().len > 0)
            model.name()
        else if (options.cli_name) |n|
            n
        else if (options.workdir_basename.len > 0) blk: {
            derived_name = sandbox.naming.derive(model.agent(), options.workdir_basename) catch break :blk "";
            break :blk derived_name.slice();
        } else "";
        self.sandbox_name = allocator.dupe(u8, resolved_sandbox_name) catch return error.OutOfMemory;
        if (self.model.needs_initialization) {
            self.layer = .template_init;
            self.loadTemplateDiscovery() catch |log_err| security.log.warn("failed to load templates", log_err);
        } else {
            self.layer = .editor;
        }
        return self;
    }

    pub fn deinit(self: *EditorDialog) void {
        self.closeSkillsOverlay();
        self.model.deinit();
        self.recreate_state.deinit();
        if (self.template_discovery) |*d| d.deinit(self.allocator);
        if (self.home.len > 0) self.allocator.free(self.home);
        if (self.default_agent.len > 0) self.allocator.free(self.default_agent);
        if (self.workdir_basename.len > 0) self.allocator.free(self.workdir_basename);
        if (self.cli_agent) |a| self.allocator.free(a);
        if (self.cli_name) |n| self.allocator.free(n);
        if (self.sandbox_name.len > 0) self.allocator.free(self.sandbox_name);
        self.clearPolicyProfiles();
        if (self.renderer) |*r| r.deinit();
        self.* = undefined;
    }

    fn clearPolicyProfiles(self: *EditorDialog) void {
        for (self.policy_profiles) |name| self.allocator.free(name);
        if (self.policy_profiles.len > 0) self.allocator.free(self.policy_profiles);
        self.policy_profiles = &.{};
        self.profiles_loaded = false;
    }

    pub fn close(self: *EditorDialog) void {
        self.closeSkillsOverlay();
        self.form.reset();
        self.close_requested = false;
        self.run_requested = false;
        self.close_after_save = false;
        if (self.model.needs_initialization) {
            self.layer = .template_init;
        } else {
            self.layer = .editor;
        }
        self.recreate_state.reset();
    }

    pub fn cancelSublayer(self: *EditorDialog) void {
        switch (self.layer) {
            .input_form => {
                self.form.reset();
                self.layer = .editor;
                self.model.clearFeedback();
            },
            .profile_picker => {
                self.layer = .editor;
                self.model.clearFeedback();
            },
            .unsaved_guard => {
                self.layer = .editor;
                self.close_after_save = false;
            },
            .recreation_confirm => {
                self.layer = .editor;
                self.close_after_save = false;
            },
            .policy_confirm => {
                self.layer = .editor;
            },
            .skills_overlay => self.closeSkillsOverlay(),
            .template_init => {},
            else => {},
        }
    }

    /// Esc from router while layer is `.confirm`: first raw escape in an editor
    /// modal cancels that modal instead of closing the whole editor.
    pub fn escapeSublayer(self: *EditorDialog) void {
        if (self.layer == .unsaved_guard) {
            // Esc always means "Stay in editor" in the unsaved-changes guard.
            self.layer = .editor;
            return;
        }
        if (self.layer == .editor and self.model.isDirty()) {
            // Dirty editor is reported as a nested layer so router Esc opens
            // the unsaved-changes guard instead of closing the dialog.
            self.layer = .unsaved_guard;
            return;
        }
        if (self.layer == .skills_overlay) {
            if (self.skills_dialog) |*sd| {
                if (sd.layer != .root) {
                    sd.cancelSublayer();
                    return;
                }
            }
            self.closeSkillsOverlay();
            return;
        }
        self.cancelSublayer();
    }

    fn loadTemplateDiscovery(self: *EditorDialog) !void {
        if (self.template_discovery) |*old| old.deinit(self.allocator);
        const tdir = self.model.templates_dir;
        const discovery = templates.discover(self.allocator, self.io, tdir, self.home) catch return error.OutOfMemory;
        self.template_discovery = discovery;
        self.template_selected = 0;
        if (discovery.items.len > 0 and discovery.items[0].kind == .template_dir) {
            self.template_mode = .override;
        } else if (discovery.templates_dir_absent) {
            self.template_mode = .copy;
        } else {
            self.template_mode = .copy;
        }
    }

    /// Applies a template initialization candidate to the current model.
    /// @implements(FLD-EDT-001.I1#97f8f911)
    pub fn applyTemplateCandidate(self: *EditorDialog, candidate: *const templates.Candidate, mode: templates.Mode) Error!void {
        const agent_text = if (self.cli_agent) |a| a else candidate.declared_agent orelse self.default_agent;
        var new_model = EditorModel.initFromCandidate(
            self.allocator,
            self.io,
            .{
                .local_path = self.model.local_path,
                .templates_dir = self.model.templates_dir,
                .write_hooks = self.write_hooks,
                .sandbox_name = self.sandbox_name,
            },
            candidate,
            mode,
            agent_text,
            self.cli_name,
            self.workdir_basename,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.MalformedYaml => {
                self.model.failExternal("selected template contains malformed YAML");
                return error.MalformedYaml;
            },
            error.InvalidTemplate => {
                self.model.failExternal("selected template is invalid");
                return error.InvalidTemplate;
            },
            else => {
                self.model.failExternal("template selection failed");
                return error.TemplateSelectionFailed;
            },
        };
        errdefer new_model.deinit();
        old_model_swap: {
            self.model.deinit();
            self.model = new_model;
            break :old_model_swap;
        }
        self.layer = .editor;
        self.model.clearFeedback();
    }

    fn selectedTemplate(self: *EditorDialog) ?*const templates.Candidate {
        const discovery = self.template_discovery orelse return null;
        if (self.template_selected >= discovery.items.len) return null;
        return &discovery.items[self.template_selected];
    }

    fn effectiveBackend(self: *EditorDialog) sandbox.backend.SbxBackend {
        if (self.backend) |b| return b;
        return self.local_backend.asBackend();
    }

    fn openSkillsOverlay(self: *EditorDialog) Error!void {
        if (self.skills_dialog != null) {
            self.layer = .skills_overlay;
            return;
        }
        const sd = skills.dialog.SkillsDialog.init(self.allocator, self.io, .{
            .local_path = self.model.local_path,
            .templates_dir = self.model.templates_dir,
            .sandbox_active = self.backend != null or self.session_mode,
        }) catch return error.OutOfMemory;
        self.skills_dialog = sd;
        if (self.skills_renderer == null) self.skills_renderer = skills.dialog.SkillsDialogRenderer.init(self.allocator);
        if (self.skills_dialog) |*dialog| {
            const be = self.effectiveBackend();
            dialog.loadFromBackend(be) catch |log_err| security.log.warn("failed to load editor data", log_err);
        }
        self.layer = .skills_overlay;
    }

    fn closeSkillsOverlay(self: *EditorDialog) void {
        if (self.skills_dialog) |*sd| {
            sd.deinit();
            self.skills_dialog = null;
        }
        if (self.skills_renderer) |*sr| {
            sr.deinit();
            self.skills_renderer = null;
        }
        if (self.layer == .skills_overlay) self.layer = .editor;
    }

    fn openTextForm(self: *EditorDialog, target: TextTarget, initial: []const u8) void {
        self.form.reset();
        self.form.kind = .text;
        self.form.target = target;
        self.form.setText(0, initial);
        self.layer = .input_form;
        self.model.clearFeedback();
    }

    fn openForm(self: *EditorDialog, kind: FormKind) void {
        self.form.reset();
        self.form.kind = kind;
        self.form.field = 0;
        self.layer = .input_form;
        self.model.clearFeedback();
    }

    fn openMountForm(self: *EditorDialog, edit_index: ?usize) void {
        self.openForm(.mount);
        self.form.edit_index = edit_index;
        self.form.read_only = true;
        if (edit_index) |idx| {
            const mounts = self.model.mounts(self.allocator) catch return;
            defer {
                for (mounts) |*m| m.deinit(self.allocator);
                if (mounts.len > 0) self.allocator.free(mounts);
            }
            if (idx < mounts.len) {
                self.form.setText(0, mounts[idx].path);
                if (mounts[idx].target) |t| self.form.setText(1, t);
                self.form.read_only = mounts[idx].read_only;
            }
        }
    }

    fn submitForm(self: *EditorDialog) Error!void {
        var oom = false;
        const value = self.form.text(0);
        switch (self.form.kind) {
            .text => {
                switch (self.form.target) {
                    .name => self.model.setNameValue(value) catch |err| {
                        if (err == error.OutOfMemory) oom = true;
                    },
                    .agent => self.model.setAgentValue(value) catch |err| {
                        if (err == error.OutOfMemory) oom = true;
                    },
                    .workspace_path => self.model.setWorkspacePathValue(value) catch |err| {
                        if (err == error.OutOfMemory) oom = true;
                    },
                    .cpus => self.model.setOptionValue("cpus", value) catch |err| {
                        if (err == error.OutOfMemory) oom = true;
                    },
                    .memory => self.model.setOptionValue("memory", value) catch |err| {
                        if (err == error.OutOfMemory) oom = true;
                    },
                    .profile => self.model.setOptionValue("profile", value) catch |err| {
                        if (err == error.OutOfMemory) oom = true;
                    },
                    .template_image => self.model.setOptionValue("template", value) catch |err| {
                        if (err == error.OutOfMemory) oom = true;
                    },
                }
            },
            .env => self.model.addEnvVar(value, self.form.text(1)) catch |err| {
                if (err == error.OutOfMemory) oom = true;
            },
            .port => {
                const host_opt: ?[]const u8 = if (self.form.text(1).len > 0) self.form.text(1) else null;
                const ip_opt: ?[]const u8 = if (self.form.text(2).len > 0) self.form.text(2) else null;
                const proto_opt: []const u8 = if (self.form.text(3).len > 0) self.form.text(3) else "tcp";
                self.model.addPort(value, host_opt, ip_opt, proto_opt) catch |err| {
                    if (err == error.OutOfMemory) oom = true;
                };
            },
            .kit => self.model.addKit(value) catch |err| {
                if (err == error.OutOfMemory) oom = true;
            },
            .secret_command => self.model.addCommandSecret(value, self.form.text(1), self.form.text(2)) catch |err| {
                if (err == error.OutOfMemory) oom = true;
            },
            .secret_ref => self.model.addRefSecret(value, self.form.text(1)) catch |err| {
                if (err == error.OutOfMemory) oom = true;
            },
            .mcp => {
                const cmd: ?[]const u8 = if (self.form.text(1).len > 0) self.form.text(1) else null;
                const url: ?[]const u8 = if (self.form.text(2).len > 0) self.form.text(2) else null;
                self.model.addMcpServer(value, cmd, url) catch |err| {
                    if (err == error.OutOfMemory) oom = true;
                };
            },
            .mount => {
                if (value.len == 0) {
                    self.model.failExternal("host path is required");
                } else {
                    const target: ?[]const u8 = if (self.form.text(1).len > 0) self.form.text(1) else null;
                    if (self.form.edit_index) |idx| {
                        self.model.editMount(idx, value, target, self.form.read_only) catch |err| {
                            if (err == error.OutOfMemory) oom = true;
                        };
                    } else {
                        self.model.addMount(value, target, self.form.read_only) catch |err| {
                            if (err == error.OutOfMemory) oom = true;
                        };
                    }
                }
            },
            .policy => self.model.addPolicy(self.form.decision, value) catch |err| {
                if (err == error.OutOfMemory) oom = true;
            },
        }
        if (oom) return error.OutOfMemory;
        if (self.model.inlineError() == null) {
            self.form.reset();
            self.layer = .editor;
        }
    }

    fn syncTemplateModeForSelection(self: *EditorDialog) void {
        self.template_mode = if (self.selectedTemplate()) |cand|
            (if (cand.kind == .template_dir) .override else .copy)
        else
            .copy;
    }

    fn handleTemplateInitKey(self: *EditorDialog, key: Key) Error!void {
        const discovery = &(self.template_discovery orelse return);
        switch (key) {
            .up => {
                if (self.template_selected > 0) {
                    self.template_selected -= 1;
                    self.syncTemplateModeForSelection();
                }
            },
            .down => {
                if (self.template_selected + 1 < discovery.items.len) {
                    self.template_selected += 1;
                    self.syncTemplateModeForSelection();
                }
            },
            .page_up => {
                if (self.template_selected != 0) {
                    self.template_selected = 0;
                    self.syncTemplateModeForSelection();
                }
            },
            .page_down => {
                if (discovery.items.len > 0 and self.template_selected != discovery.items.len - 1) {
                    self.template_selected = discovery.items.len - 1;
                    self.syncTemplateModeForSelection();
                }
            },
            .tab, .backtab => {
                if (self.selectedTemplate()) |cand| {
                    if (cand.kind == .template_dir) {
                        self.template_mode = if (self.template_mode == .override) .copy else .override;
                    } else {
                        self.template_mode = .copy;
                    }
                }
            },
            .escape => self.close_requested = true,
            .enter => {
                const cand = self.selectedTemplate() orelse return;
                self.applyTemplateCandidate(cand, self.template_mode) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {},
                };
            },
            .char => |ch| switch (ch) {
                'j' => {
                    if (self.template_selected + 1 < discovery.items.len) {
                        self.template_selected += 1;
                        self.syncTemplateModeForSelection();
                    }
                },
                'k' => {
                    if (self.template_selected > 0) {
                        self.template_selected -= 1;
                        self.syncTemplateModeForSelection();
                    }
                },
                else => {},
            },
            else => {},
        }
    }

    fn selectedLocalMountIndex(self: *EditorDialog) ?usize {
        if (self.model.section != .identity or self.model.selected_row < 5) return null;
        const local_count = self.model.localMountCount();
        const idx = self.model.selected_row - 5;
        if (idx >= local_count) return null;
        return idx;
    }

    fn selectedPolicyIndex(self: *EditorDialog) ?usize {
        if (self.model.section != .network or self.model.selected_row == 0) return null;
        const idx = self.model.selected_row - 1;
        if (idx >= self.model.policies().total()) return null;
        return idx;
    }

    fn selectedInheritedPolicyIndex(self: *EditorDialog) ?usize {
        if (self.model.section != .network or self.model.selected_row == 0) return null;
        const local_total = self.model.policies().total();
        const idx = self.model.selected_row - 1;
        if (idx < local_total) return null;
        const inherited = self.model.inheritedPolicies() orelse return null;
        const inherited_idx = idx - local_total;
        if (inherited_idx >= inherited.total()) return null;
        return inherited_idx;
    }

    fn selectedEffectivePolicyIndex(self: *EditorDialog) ?usize {
        if (self.model.section != .network or self.model.selected_row == 0) return null;
        const before_effective = self.model.policies().total() + self.model.inheritedPolicyCount();
        const idx = self.model.selected_row - 1;
        if (idx < before_effective) return null;
        const effective_idx = idx - before_effective;
        if (effective_idx >= self.model.effectivePolicyCount()) return null;
        return effective_idx;
    }

    fn refreshNetworkPolicies(self: *EditorDialog) Error!void {
        self.network_loaded = true;
        if (self.sandbox_name.len == 0) {
            self.model.clearEffectivePolicies();
            return;
        }
        security.input.validateSandboxName(self.sandbox_name) catch {
            self.model.clearEffectivePolicies();
            return;
        };
        const backend = self.effectiveBackend();
        switch (backend.listPolicies(self.allocator, self.sandbox_name)) {
            .ok => |rules| {
                defer sandbox.backend.freeItems(sandbox.backend.PolicyRule, self.allocator, rules);
                self.model.setEffectivePolicies(rules) catch return error.OutOfMemory;
            },
            .err => |be_val| {
                var be = be_val;
                be.deinit(self.allocator);
                self.model.clearEffectivePolicies();
            },
        }
    }

    fn loadPolicyProfiles(self: *EditorDialog) Error!void {
        if (self.profiles_loaded) return;
        self.clearPolicyProfiles();
        const backend = self.effectiveBackend();
        switch (backend.listPolicyProfiles(self.allocator)) {
            .ok => |items| {
                defer sandbox.backend.freeItems(sandbox.backend.PolicyProfile, self.allocator, items);
                var list: std.ArrayList([]u8) = .empty;
                errdefer {
                    for (list.items) |name| self.allocator.free(name);
                    list.deinit(self.allocator);
                }
                for (items) |item| {
                    const name = std.mem.trim(u8, item.name, " \t\r\n");
                    if (!editor_model.EditorModel.validProfileName(name)) continue;
                    const copy = self.allocator.dupe(u8, name) catch return error.OutOfMemory;
                    list.append(self.allocator, copy) catch {
                        self.allocator.free(copy);
                        return error.OutOfMemory;
                    };
                }
                self.policy_profiles = list.toOwnedSlice(self.allocator) catch return error.OutOfMemory;
                self.profiles_loaded = true;
            },
            .err => |be_val| {
                var be = be_val;
                be.deinit(self.allocator);
                self.profiles_loaded = true;
            },
        }
    }

    fn openProfilePicker(self: *EditorDialog) Error!void {
        try self.loadPolicyProfiles();
        if (self.policy_profiles.len == 0) {
            self.openTextForm(.profile, self.model.optionValue("profile") orelse "");
            return;
        }
        self.profile_picker_index = self.policy_profiles.len;
        if (self.model.optionValue("profile")) |current| {
            for (self.policy_profiles, 0..) |name, i| {
                if (std.mem.eql(u8, name, current)) {
                    self.profile_picker_index = i;
                    break;
                }
            }
        }
        self.layer = .profile_picker;
        self.model.clearFeedback();
    }

    fn profilePickerRowCount(self: *const EditorDialog) usize {
        return self.policy_profiles.len + 2;
    }

    fn handleProfilePickerKey(self: *EditorDialog, key: Key) Error!void {
        const total = self.profilePickerRowCount();
        switch (key) {
            .escape => {
                self.layer = .editor;
                self.model.clearFeedback();
            },
            .up => if (self.profile_picker_index > 0) {
                self.profile_picker_index -= 1;
            },
            .down => if (self.profile_picker_index + 1 < total) {
                self.profile_picker_index += 1;
            },
            .page_up => self.profile_picker_index = 0,
            .page_down => self.profile_picker_index = total - 1,
            .enter => try self.applyProfilePickerSelection(),
            .char => |ch| switch (ch) {
                'j' => if (self.profile_picker_index + 1 < total) {
                    self.profile_picker_index += 1;
                },
                'k' => if (self.profile_picker_index > 0) {
                    self.profile_picker_index -= 1;
                },
                'm' => self.openTextForm(.profile, self.model.optionValue("profile") orelse ""),
                else => {},
            },
            else => {},
        }
    }

    fn applyProfilePickerSelection(self: *EditorDialog) Error!void {
        const idx = self.profile_picker_index;
        if (idx < self.policy_profiles.len) {
            self.model.setOptionValue("profile", self.policy_profiles[idx]) catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
            };
        } else if (idx == self.policy_profiles.len) {
            self.openTextForm(.profile, self.model.optionValue("profile") orelse "");
            return;
        } else {
            self.model.setOptionValue("profile", "") catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
            };
        }
        if (self.model.inlineError() == null) self.layer = .editor;
    }

    fn handleEditorKey(self: *EditorDialog, key: Key) Error!void {
        switch (key) {
            .tab => {
                self.model.nextSection();
                if (self.model.section == .network) try self.refreshNetworkPolicies();
                return;
            },
            .backtab => {
                self.model.prevSection();
                if (self.model.section == .network) try self.refreshNetworkPolicies();
                return;
            },
            .escape => {
                if (self.model.isDirty()) {
                    self.layer = .unsaved_guard;
                } else {
                    self.close_requested = true;
                }
                return;
            },
            .ctrl_p => {
                self.model.toggleNarrowPane();
                return;
            },
            .ctrl_s => {
                try self.handleSave();
                return;
            },
            .ctrl_r => {
                if (!self.session_mode) {
                    if (self.model.saveAll()) |_| {
                        self.run_requested = true;
                        self.close_requested = true;
                    } else |_| {}
                } else {
                    try self.handleSave();
                }
                return;
            },
            .ctrl_q => {
                if (self.model.isDirty()) {
                    self.layer = .unsaved_guard;
                    if (!self.session_mode) self.close_after_save = true;
                } else {
                    self.close_requested = true;
                }
                return;
            },
            .page_up => {
                self.model.scrollPreview(-@as(isize, @intCast(self.model.pageSize())));
                return;
            },
            .page_down => {
                self.model.scrollPreview(@intCast(self.model.pageSize()));
                return;
            },
            .ctrl_u => {
                self.model.scrollPreview(-@as(isize, @intCast(self.model.pageSize())));
                return;
            },
            .ctrl_d => {
                self.model.scrollPreview(@intCast(self.model.pageSize()));
                return;
            },
            .up => {
                self.model.moveSelection(-1);
                return;
            },
            .down => {
                self.model.moveSelection(1);
                return;
            },
            else => {},
        }
        switch (key) {
            .char => |ch| {
                if (ch >= '1' and ch <= '4') {
                    self.model.selectSection(editor_model.Section.fromIndex(ch - '1'));
                    if (self.model.section == .network) try self.refreshNetworkPolicies();
                    return;
                }
                switch (ch) {
                    'k' => {
                        if (self.model.section == .options) {
                            try self.openSkillsOverlay();
                        } else {
                            self.model.moveSelection(-1);
                        }
                    },
                    'j' => {
                        self.model.moveSelection(1);
                    },
                    'h' => {
                        if (self.model.section == .runtime) self.model.selectRuntimeTab(self.model.runtime_tab.prev());
                    },
                    'l' => {
                        if (self.model.section == .runtime) self.model.selectRuntimeTab(self.model.runtime_tab.next());
                    },
                    ' ' => try self.activateCurrentRow(true),
                    't' => {
                        if (self.model.section == .identity and self.model.selected_row == 2) {
                            self.model.toggleTemplateMode() catch |log_err| security.log.warn("failed to toggle template mode", log_err);
                        }
                    },
                    'a' => try self.handleContextChar('a'),
                    'b' => try self.handleContextChar('b'),
                    'e' => try self.handleContextChar('e'),
                    'r' => try self.handleContextChar('r'),
                    'd' => try self.handleContextChar('d'),
                    'i' => try self.handleContextChar('i'),
                    '[' => {
                        if (self.model.section == .runtime) self.model.selectRuntimeTab(self.model.runtime_tab.prev());
                    },
                    ']' => {
                        if (self.model.section == .runtime) self.model.selectRuntimeTab(self.model.runtime_tab.next());
                    },
                    'R' => {
                        if (self.model.section == .runtime and self.model.runtime_tab == .secrets) self.openForm(.secret_ref);
                    },
                    'f' => {
                        if (self.model.section == .runtime and self.model.runtime_tab == .secrets) self.openForm(.secret_ref);
                    },
                    else => {},
                }
            },
            .left => try self.cycleCurrentSelector(false),
            .right => try self.cycleCurrentSelector(true),
            .enter => try self.activateCurrentRow(false),
            else => {},
        }
    }

    fn handleContextChar(self: *EditorDialog, ch: u8) Error!void {
        switch (self.model.section) {
            .identity => {
                if (ch == 'a') {
                    self.openMountForm(null);
                } else if (ch == 'e') {
                    if (self.selectedLocalMountIndex()) |idx| self.openMountForm(idx) else self.model.failExternal("refused: inherited mount is read-only");
                } else if (ch == 'r') {
                    if (self.selectedLocalMountIndex()) |idx| self.model.toggleMountReadOnly(idx) catch |log_err| security.log.warn("failed to toggle mount mode", log_err);
                } else if (ch == 'd') {
                    if (self.selectedLocalMountIndex()) |idx| self.model.removeMount(idx) catch |log_err| security.log.warn("failed to remove mount", log_err);
                }
            },
            .options => {
                if (ch == 'k') try self.openSkillsOverlay();
            },
            .network => {
                if (ch == 'a') {
                    self.openForm(.policy);
                    self.form.decision = .allow;
                } else if (ch == 'b') {
                    self.openForm(.policy);
                    self.form.decision = .deny;
                } else if (ch == 'd') {
                    if (self.selectedPolicyIndex()) |idx| {
                        _ = self.model.removePolicy(idx);
                    } else if (self.selectedInheritedPolicyIndex() != null) {
                        self.model.failExternal("inherited template policy is read-only");
                    } else if (self.selectedEffectivePolicyIndex() != null) {
                        self.model.failExternal("sbx policy rule is read-only");
                    }
                } else if (ch == 'i') {
                    const count = self.model.importPolicies(self.effectiveBackend(), self.sandbox_name) catch 0;
                    _ = count;
                    try self.refreshNetworkPolicies();
                } else if (ch == 'r' or ch == 'e') {
                    if (self.selectedPolicyIndex()) |idx| {
                        self.model.togglePolicy(idx) catch |log_err| security.log.warn("failed to toggle policy", log_err);
                    } else if (self.selectedInheritedPolicyIndex() != null) {
                        self.model.failExternal("inherited template policy is read-only");
                    } else if (self.selectedEffectivePolicyIndex() != null) {
                        self.model.failExternal("sbx policy rule is read-only");
                    }
                }
            },
            .runtime => {
                if (ch == 'a') {
                    switch (self.model.runtime_tab) {
                        .env => self.openForm(.env),
                        .ports => self.openForm(.port),
                        .kits => self.openForm(.kit),
                        .secrets => self.openForm(.secret_command),
                        .mcp => self.openForm(.mcp),
                    }
                } else if (ch == 'd') {
                    self.removeSelectedRuntimeEntry();
                } else if (ch == 'e' or ch == 'r') {
                    // Toggle runtime selectors or edit selected entry where applicable.
                }
            },
        }
    }

    fn removeSelectedRuntimeEntry(self: *EditorDialog) void {
        const idx = self.model.selected_row;
        switch (self.model.runtime_tab) {
            .env => {
                const entries = self.model.envEntries(self.allocator) catch return;
                defer {
                    for (entries) |*e| e.deinit(self.allocator);
                    if (entries.len > 0) self.allocator.free(entries);
                }
                if (idx < entries.len) self.model.removeEnvVar(entries[idx].key);
            },
            .ports => self.model.removePort(idx),
            .kits => self.model.removeKit(idx),
            .secrets => {
                const decls = self.model.secrets(self.allocator) catch return;
                defer {
                    for (decls) |*d| d.deinit(self.allocator);
                    if (decls.len > 0) self.allocator.free(decls);
                }
                if (idx < decls.len) _ = self.model.removeSecret(decls[idx].service);
            },
            .mcp => self.model.removeMcpServer(idx),
        }
    }

    fn cycleCurrentSelector(self: *EditorDialog, forward: bool) Error!void {
        if (self.model.section == .runtime) {
            self.model.selectRuntimeTab(if (forward) self.model.runtime_tab.next() else self.model.runtime_tab.prev());
            return;
        }
        if (self.model.section == .options) {
            switch (self.model.selected_row) {
                2 => self.model.cycleSkillsModeDirection(forward) catch |log_err| security.log.warn("failed to change skills mode", log_err),
                5 => self.model.cyclePullPolicyDirection(forward) catch |log_err| security.log.warn("failed to change pull policy", log_err),
                7 => self.model.toggleFuse() catch |log_err| security.log.warn("failed to toggle fuse", log_err),
                else => {},
            }
        } else if (self.model.section == .identity and self.model.selected_row == 4) {
            self.model.toggleWorkspaceClone() catch |log_err| security.log.warn("failed to toggle workspace clone", log_err);
        } else if (self.model.section == .network) {
            if (self.selectedPolicyIndex()) |idx| {
                self.model.togglePolicy(idx) catch |log_err| security.log.warn("failed to toggle policy", log_err);
            } else if (self.selectedInheritedPolicyIndex() != null) {
                self.model.failExternal("inherited template policy is read-only");
            } else if (self.selectedEffectivePolicyIndex() != null) {
                self.model.failExternal("sbx policy rule is read-only");
            }
        }
    }

    fn activateCurrentRow(self: *EditorDialog, space_only: bool) Error!void {
        const row = self.model.selected_row;
        switch (self.model.section) {
            .identity => {
                if (row == 0) {
                    if (!space_only) self.openTextForm(.name, self.model.name());
                } else if (row == 1) {
                    if (!space_only) self.openTextForm(.agent, self.model.agent());
                } else if (row == 2) {
                    if (!space_only) self.model.toggleTemplateMode() catch |log_err| security.log.warn("failed to toggle template mode", log_err);
                } else if (row == 3) {
                    if (!space_only) self.openTextForm(.workspace_path, self.model.workspacePath());
                } else if (row == 4) {
                    self.model.toggleWorkspaceClone() catch |log_err| security.log.warn("failed to toggle workspace clone", log_err);
                } else if (self.selectedLocalMountIndex()) |idx| {
                    if (!space_only) self.openMountForm(idx);
                } else {
                    self.model.failExternal("inherited template mount is read-only");
                }
            },
            .options => switch (row) {
                0 => if (!space_only) self.openTextForm(.cpus, self.model.optionValue("cpus") orelse "0"),
                1 => if (!space_only) self.openTextForm(.memory, self.model.optionValue("memory") orelse ""),
                2 => self.model.cycleSkillsMode() catch |log_err| security.log.warn("failed to change skills mode", log_err),
                3 => try self.openSkillsOverlay(),
                4 => try self.openProfilePicker(),
                5 => self.model.cyclePullPolicy() catch |log_err| security.log.warn("failed to change pull policy", log_err),
                6 => if (!space_only) self.openTextForm(.template_image, self.model.optionValue("template") orelse ""),
                7 => self.model.toggleFuse() catch |log_err| security.log.warn("failed to toggle fuse", log_err),
                8 => self.model.failExternal("writableEnvFiles is locked to false"),
                else => {},
            },
            .network => {
                if (row == 0) {
                    if (!space_only) try self.openProfilePicker();
                } else if (self.selectedPolicyIndex()) |idx| {
                    self.model.togglePolicy(idx) catch |log_err| security.log.warn("failed to toggle policy", log_err);
                } else if (self.selectedInheritedPolicyIndex() != null) {
                    self.model.failExternal("inherited template policy is read-only");
                } else if (self.selectedEffectivePolicyIndex() != null) {
                    self.model.failExternal("sbx policy rule is read-only");
                }
            },
            .runtime => {},
        }
    }

    fn handleFormKey(self: *EditorDialog, key: Key) Error!void {
        switch (key) {
            .escape => {
                self.form.reset();
                self.layer = .editor;
                self.model.clearFeedback();
            },
            .tab, .down => self.form.advance(),
            .backtab, .up => self.form.retreat(),
            .backspace => self.form.backspace(),
            .enter => try self.submitForm(),
            .char => |ch| {
                if (self.form.kind == .mount and self.form.field == 2) {
                    if (ch == ' ') self.form.read_only = !self.form.read_only;
                    return;
                }
                if (ch < 0x20 or ch > 0x7e) return;
                self.form.appendChar(ch) catch {
                    self.model.failExternal("input exceeds maximum length");
                };
            },
            else => {},
        }
    }

    fn handleUnsavedGuard(self: *EditorDialog, key: Key, host: ?*tui.session.DialogHost) Error!void {
        switch (key) {
            .escape => {
                self.layer = .editor;
                self.close_after_save = false;
            },
            .char => |ch| switch (ch) {
                's', 'S' => {
                    if (self.session_mode) {
                        self.close_after_save = true;
                        try self.handleSave();
                    } else {
                        self.model.saveAll() catch {
                            if (self.model.inlineError() == null) {
                                self.model.failExternal("failed to save sbxenv.yaml");
                            }
                            return;
                        };
                        if (self.model.inlineError() == null) {
                            self.layer = .editor;
                            self.close_requested = true;
                        }
                    }
                },
                'd', 'D' => {
                    self.layer = .editor;
                    self.close_requested = true;
                },
                else => {},
            },
            else => {
                _ = host;
            },
        }
    }

    /// @implements(FLD-EDT-002.I1#381bf1c8)
    fn handleRecreationConfirm(self: *EditorDialog, key: Key, host: ?*tui.session.DialogHost) Error!void {
        switch (key) {
            .escape => {
                self.layer = .editor;
                self.close_after_save = false;
            },
            .enter => try self.confirmRecreation(host),
            .char => |ch| switch (ch) {
                'y', 'Y' => try self.confirmRecreation(host),
                's', 'S' => try self.saveWithoutRecreation(),
                'n', 'N' => {
                    self.layer = .editor;
                    self.close_after_save = false;
                },
                else => {},
            },
            else => {},
        }
    }

    /// @implements(FLD-EDT-002.I2#79fc9e62)
    /// @implements(FLD-EDT-002.I3#1b5d261b)
    fn saveWithoutRecreation(self: *EditorDialog) Error!void {
        self.model.saveAll() catch {
            self.layer = .editor;
            return;
        };
        if (self.model.inlineError() != null) {
            self.layer = .editor;
            return;
        }
        self.model.setNoticeOwned("Saved sbxenv.yaml and .perithek.yaml; changes apply on next launch") catch |log_err| security.log.warn("failed to set editor notice", log_err);
        self.layer = .editor;
        if (self.close_after_save) {
            self.close_requested = true;
            self.close_after_save = false;
        }
    }

    fn confirmRecreation(self: *EditorDialog, host: ?*tui.session.DialogHost) Error!void {
        const h = host orelse {
            self.model.failExternal("sandbox recreation requires a live session");
            self.layer = .editor;
            return;
        };
        // Do not persist anything before steps 1-3 complete: step 4 commits
        // sbxenv.yaml and .perithek.yaml after `sbx env rm` succeeds.
        self.recreate_state.reset();
        h.router.beginRecreation(.host_user_key) catch {
            self.layer = .editor;
            return;
        };
        self.layer = .recreating;
        if (self.close_after_save) self.close_after_save = false;
    }

    fn writeRecreationLocal(
        ctx: ?*anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        local_path: []const u8,
    ) recreate.WriteError!void {
        _ = allocator;
        _ = io;
        _ = local_path;
        const self: *EditorDialog = @ptrCast(@alignCast(ctx.?));
        self.model.saveAll() catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.WriteFailed,
        };
    }

    fn syncPoliciesAfterRecreation(self: *EditorDialog, host: *tui.session.DialogHost) void {
        const local_path = if (host.local_sbxenv_path.len > 0) host.local_sbxenv_path else self.model.local_path;
        var effective = sidecar_mod.loadEffectivePolicies(
            self.allocator,
            self.io,
            local_path,
            self.model.templates_dir,
            null,
        ) catch {
            self.model.failExternal("failed to load declared .perithek.yaml policies");
            return;
        };
        defer effective.deinit(self.allocator);
        const result = sidecar_mod.syncDeclaredPolicies(
            self.allocator,
            host.backend,
            host.sandbox_name,
            &effective,
        ) catch {
            self.model.failExternal("failed to apply .perithek.yaml policies after recreation");
            return;
        };
        const summary = sidecar_mod.summaryAlloc(self.allocator, result) catch "";
        defer if (summary.len > 0) self.allocator.free(summary);
        self.model.setNoticeOwned(summary) catch |log_err| security.log.warn("failed to set editor notice", log_err);
    }

    fn handlePolicyConfirm(self: *EditorDialog, key: Key, host: ?*tui.session.DialogHost) Error!void {
        switch (key) {
            .escape => {
                self.layer = .editor;
                if (self.close_after_save) {
                    self.close_requested = true;
                    self.close_after_save = false;
                }
            },
            .enter => try self.applyPolicySync(host),
            .char => |ch| switch (ch) {
                'y', 'Y' => try self.applyPolicySync(host),
                'n', 'N' => {
                    self.layer = .editor;
                    if (self.close_after_save) {
                        self.close_requested = true;
                        self.close_after_save = false;
                    }
                },
                else => {},
            },
            else => {},
        }
    }

    fn applyPolicySync(self: *EditorDialog, host: ?*tui.session.DialogHost) Error!void {
        const h = host orelse {
            self.layer = .editor;
            return;
        };
        var effective = sidecar_mod.loadEffectivePolicies(
            self.allocator,
            self.io,
            self.model.local_path,
            self.model.templates_dir,
            null,
        ) catch {
            self.model.failExternal("failed to load declared .perithek.yaml policies");
            self.layer = .editor;
            return;
        };
        defer effective.deinit(self.allocator);
        const result = sidecar_mod.syncDeclaredPolicies(
            self.allocator,
            h.backend,
            h.sandbox_name,
            &effective,
        ) catch {
            self.model.failExternal("failed to apply .perithek.yaml policies live");
            self.layer = .editor;
            return;
        };
        const summary = sidecar_mod.summaryAlloc(self.allocator, result) catch "";
        defer if (summary.len > 0) self.allocator.free(summary);
        self.model.setNoticeOwned(summary) catch |log_err| security.log.warn("failed to set editor notice", log_err);
        self.layer = .editor;
        if (self.close_after_save) {
            self.close_requested = true;
            self.close_after_save = false;
        }
    }

    fn handleSave(self: *EditorDialog) Error!void {
        self.model.clearFeedback();
        if (!self.session_mode) {
            self.model.saveAll() catch {
                if (self.model.inlineError() == null) self.model.failExternal("failed to save sbxenv.yaml");
                self.close_after_save = false;
                return;
            };
            if (self.model.inlineError() == null and self.close_after_save) {
                self.close_requested = true;
                self.close_after_save = false;
            }
            return;
        }
        const change = self.model.changeKind();
        switch (change) {
            .none => {
                self.model.saveAll() catch {
                    if (self.model.inlineError() == null) self.model.failExternal("failed to save sbxenv.yaml");
                    self.close_after_save = false;
                    return;
                };
                if (self.model.inlineError() == null) {
                    self.layer = .editor;
                    if (self.close_after_save) {
                        self.close_requested = true;
                        self.close_after_save = false;
                    }
                }
            },
            .policy_only => {
                self.model.saveSidecarOnly() catch {
                    if (self.model.inlineError() == null) self.model.failExternal("failed to save .perithek.yaml");
                    self.close_after_save = false;
                    self.layer = .editor;
                    return;
                };
                if (self.model.inlineError() == null) self.layer = .policy_confirm;
            },
            .creation => {
                self.layer = .recreation_confirm;
            },
        }
    }

    /// Handles one normalized host-authorized key. Rejects non-host origins.
    /// @implements(FLD-EDT-001.I9#cf3ad5cb)
    /// @implements(TUI-NAV-001.I8#020bb9bb)
    pub fn handleKey(
        self: *EditorDialog,
        key: Key,
        origin: security.authz.Origin,
        host: ?*tui.session.DialogHost,
    ) Error!void {
        if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
        switch (self.layer) {
            .template_init => try self.handleTemplateInitKey(key),
            .editor => try self.handleEditorKey(key),
            .input_form => try self.handleFormKey(key),
            .profile_picker => try self.handleProfilePickerKey(key),
            .unsaved_guard => try self.handleUnsavedGuard(key, host),
            .recreation_confirm => try self.handleRecreationConfirm(key, host),
            .policy_confirm => try self.handlePolicyConfirm(key, host),
            .skills_overlay => try self.handleSkillsOverlayKey(key),
            .recreating, .recovery_error => {},
        }
    }

    fn handleSkillsOverlayKey(self: *EditorDialog, key: Key) Error!void {
        const sd = &(self.skills_dialog orelse {
            self.layer = .editor;
            return;
        });
        if (key == .escape and sd.layer == .root) {
            self.closeSkillsOverlay();
            return;
        }
        if (key == .ctrl_p) return;
        const mapped: skills.dialog.Key = switch (key) {
            .up => .up,
            .down => .down,
            .left => .left,
            .right => .right,
            .page_up => .page_up,
            .page_down => .page_down,
            .tab => .tab,
            .backtab => .shift_tab,
            .escape => .escape,
            .enter => .enter,
            .backspace => .backspace,
            .char => |ch| .{ .char = ch },
            else => return,
        };
        sd.handleKey(mapped, .host_user_key, self.effectiveBackend()) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {},
        };
    }

    pub fn handlePaste(self: *EditorDialog, text: []const u8, origin: security.authz.Origin) Error!void {
        if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
        if (self.layer == .input_form) {
            for (text) |ch| {
                if (ch < 0x20 or ch > 0x7e) continue;
                if (self.form.kind == .mount and self.form.field == 2) continue;
                self.form.appendChar(ch) catch |log_err| security.log.warn("failed to append form character", log_err);
            }
        } else if (self.layer == .skills_overlay) {
            if (self.skills_dialog) |*sd| sd.handlePaste(text, .host_user_key) catch |log_err| security.log.warn("failed to handle skills paste", log_err);
        }
    }

    fn workspaceMountsFromModel(self: *EditorDialog) Error![]terminal.cli.WorkspaceMount {
        const mounts = self.model.mounts(self.allocator) catch return error.OutOfMemory;
        defer {
            for (mounts) |*m| m.deinit(self.allocator);
            if (mounts.len > 0) self.allocator.free(mounts);
        }
        const out = self.allocator.alloc(terminal.cli.WorkspaceMount, mounts.len) catch return error.OutOfMemory;
        var filled: usize = 0;
        errdefer {
            for (out[0..filled]) |m| {
                self.allocator.free(m.path);
                if (m.target) |t| self.allocator.free(t);
            }
            self.allocator.free(out);
        }
        for (mounts, 0..) |m, i| {
            const path_copy = self.allocator.dupe(u8, m.path) catch return error.OutOfMemory;
            const target_copy: ?[]u8 = if (m.target) |t| (self.allocator.dupe(u8, t) catch {
                self.allocator.free(path_copy);
                return error.OutOfMemory;
            }) else null;
            out[i] = .{ .path = path_copy, .target = target_copy, .read_only = m.read_only };
            filled = i + 1;
        }
        return out;
    }

    fn freeWorkspaceMounts(self: *EditorDialog, mounts: []terminal.cli.WorkspaceMount) void {
        for (mounts) |m| {
            self.allocator.free(m.path);
            if (m.target) |t| self.allocator.free(t);
        }
        if (mounts.len > 0) self.allocator.free(mounts);
    }

    /// Advances one recreation step per session tick (non-blocking, `FLD-REC-001`).
    pub fn stepRecreation(self: *EditorDialog, host: *tui.session.DialogHost) Error!bool {
        if (self.layer != .recreating) return false;
        if (self.recreate_state.isComplete()) {
            host.router.finishRecreation(.succeeded) catch |log_err| security.log.warn("failed to update recreation state", log_err);
            self.layer = .editor;
            self.close_requested = true;
            return true;
        }
        const mounts = try self.workspaceMountsFromModel();
        defer self.freeWorkspaceMounts(mounts);
        const local_path = if (host.local_sbxenv_path.len > 0) host.local_sbxenv_path else self.model.local_path;
        const ctx = recreate.Context{
            .allocator = self.allocator,
            .io = self.io,
            .backend = host.backend,
            .worker = host.worker,
            .manager = host.manager,
            .sandbox_name = host.sandbox_name,
            .env_paths = host.env_paths,
            .cli_name = host.cli_name,
            .sbxenv_name = host.sbxenv_name,
            .local_path = local_path,
            .mounts = mounts,
            .hooks = self.write_hooks,
            .write_local_fn = writeRecreationLocal,
            .write_local_ctx = self,
        };
        const ok = recreate.runOneStep(&ctx, &self.recreate_state);
        if (!ok) {
            host.router.finishRecreation(.failed) catch |log_err| security.log.warn("failed to update recreation state", log_err);
            self.layer = .recovery_error;
            return false;
        }
        if (self.recreate_state.isComplete()) {
            self.syncPoliciesAfterRecreation(host);
            host.router.finishRecreation(.succeeded) catch |log_err| security.log.warn("failed to update recreation state", log_err);
            self.layer = .editor;
            self.close_requested = true;
        }
        return true;
    }

    pub fn beginRetry(self: *EditorDialog, host: *tui.session.DialogHost) Error!void {
        if (self.layer != .recovery_error) return;
        if (host.router.focus.dialog) |dlg| {
            if (dlg.layer != .recreating) host.router.beginRecreation(.host_user_key) catch |log_err| security.log.warn("failed to begin recreation", log_err);
        }
        self.layer = .recreating;
    }

    pub fn renderIntoWindow(self: *EditorDialog, win: vaxis.Window) Error!void {
        if (self.renderer == null) self.renderer = EditorDialogRenderer.init(self.allocator);
        return self.renderer.?.drawIntoWindow(win, self);
    }
};

const syntax_class = enum { divider, comment, key, string, literal, plain };

const PreviewLine = struct {
    text: []const u8,
    class: syntax_class,
    key_end: usize,
};

fn classifyLine(raw: []const u8) PreviewLine {
    const trimmed = std.mem.trim(u8, raw, " \t\r");
    if (std.mem.startsWith(u8, trimmed, "\u{2500}\u{2500}")) return .{ .text = raw, .class = .divider, .key_end = 0 };
    if (trimmed.len == 0) return .{ .text = raw, .class = .plain, .key_end = 0 };
    if (trimmed[0] == '#') return .{ .text = raw, .class = .comment, .key_end = 0 };
    if (std.mem.indexOfScalar(u8, raw, ':')) |colon| {
        const after = std.mem.trim(u8, raw[colon + 1 ..], " \t\r");
        var cls: syntax_class = .plain;
        if (std.mem.eql(u8, after, "true") or std.mem.eql(u8, after, "false") or
            (after.len > 0 and std.ascii.isDigit(after[0]) and std.mem.indexOfScalar(u8, after, '"') == null))
        {
            cls = .literal;
        } else if (after.len > 0 and (after[0] == '"' or after[0] == '\'')) {
            cls = .string;
        }
        return .{ .text = raw, .class = cls, .key_end = colon };
    }
    if (std.mem.startsWith(u8, trimmed, "- ")) {
        const after = trimmed[2..];
        const cls: syntax_class = if (after.len > 0 and (after[0] == '"' or after[0] == '\'')) .string else .string;
        return .{ .text = raw, .class = cls, .key_end = 0 };
    }
    return .{ .text = raw, .class = .plain, .key_end = std.math.maxInt(usize) };
}

/// Native libvaxis renderer for the side-by-side WYSIWYG editor using the
/// active `Theme` palette (`FLD-EDT-001.I2`, `TUI-THM-001.I3`).
/// @implements(SEC-DSP-001.I1#537d2660)
pub const EditorDialogRenderer = struct {
    arena: std.heap.ArenaAllocator,

    pub fn init(allocator: std.mem.Allocator) EditorDialogRenderer {
        return .{ .arena = std.heap.ArenaAllocator.init(allocator) };
    }

    pub fn deinit(self: *EditorDialogRenderer) void {
        self.arena.deinit();
        self.* = undefined;
    }

    fn clean(arena: std.mem.Allocator, text: []const u8) Error![]const u8 {
        return security.display.sanitizeUiText(arena, text) catch return error.OutOfMemory;
    }

    fn drawText(
        win: vaxis.Window,
        col_in: u16,
        row: u16,
        text: []const u8,
        max_cols: u16,
        fg: tui.tokens.Rgb,
        bg: tui.tokens.Rgb,
        bold: bool,
        dim: bool,
    ) u16 {
        if (max_cols == 0 or row >= win.height or col_in >= win.width) return 0;
        const limit: usize = @min(@as(usize, max_cols), @as(usize, win.width - col_in));
        if (limit == 0) return 0;
        const style = vaxis.Cell.Style{
            .fg = fg.toVaxis(),
            .bg = bg.toVaxis(),
            .bold = bold,
            .dim = dim,
        };
        var it = vaxis.unicode.graphemeIterator(text);
        var x = col_in;
        var written: u16 = 0;
        while (it.next()) |g| {
            const bytes = text[g.start .. g.start + g.len];
            const w_raw = vaxis.gwidth.gwidth(bytes, .unicode);
            if (w_raw == 0 or w_raw > 2) continue;
            if (written + w_raw > limit) break;
            if (@as(usize, x) + w_raw > win.width) break;
            win.writeCell(x, row, .{
                .char = .{ .grapheme = bytes, .width = @intCast(w_raw) },
                .style = style,
            });
            if (w_raw == 2 and x + 1 < win.width) {
                win.writeCell(x + 1, row, .{
                    .char = .{ .grapheme = " ", .width = 1 },
                    .style = style,
                });
            }
            x += @intCast(w_raw);
            written += @intCast(w_raw);
        }
        return written;
    }

    fn drawPanelBorder(win: vaxis.Window, x: u16, y: u16, w: u16, h: u16, border: tui.tokens.Rgb, bg: tui.tokens.Rgb, title: []const u8, title_fg: tui.tokens.Rgb) void {
        if (w < 2 or h < 2) return;
        const style = vaxis.Cell.Style{ .fg = border.toVaxis(), .bg = bg.toVaxis(), .bold = true };
        var col: u16 = 0;
        while (col < w) : (col += 1) {
            const top: []const u8 = if (col == 0) "\u{256D}" else if (col == w - 1) "\u{256E}" else "\u{2500}";
            const bot: []const u8 = if (col == 0) "\u{2570}" else if (col == w - 1) "\u{256F}" else "\u{2500}";
            win.writeCell(x + col, y, .{ .char = .{ .grapheme = top, .width = 1 }, .style = style });
            win.writeCell(x + col, y + h - 1, .{ .char = .{ .grapheme = bot, .width = 1 }, .style = style });
        }
        var r: u16 = 1;
        while (r + 1 < h) : (r += 1) {
            win.writeCell(x, y + r, .{ .char = .{ .grapheme = "\u{2502}", .width = 1 }, .style = style });
            win.writeCell(x + w - 1, y + r, .{ .char = .{ .grapheme = "\u{2502}", .width = 1 }, .style = style });
        }
        if (title.len > 0 and w > 4) {
            _ = drawText(win, x + 2, y, title, w - 4, title_fg, bg, true, false);
        }
    }

    fn drawModalBox(win: vaxis.Window, border: tui.tokens.Rgb, bg: tui.tokens.Rgb, title: []const u8) ?vaxis.Window {
        if (win.width < 12 or win.height < 6) return null;
        const bw: u16 = @min(win.width - 4, 86);
        const bh: u16 = @min(win.height - 2, 18);
        const bx: u16 = (win.width - bw) / 2;
        const by: u16 = (win.height - bh) / 2;
        const box = win.child(.{ .x_off = @intCast(bx), .y_off = @intCast(by), .width = bw, .height = bh });
        box.fill(.{ .char = .{ .grapheme = " ", .width = 1 }, .style = .{ .fg = tui.tokens.activeTheme().text_primary.toVaxis(), .bg = bg.toVaxis() } });
        drawPanelBorder(win, bx, by, bw, bh, border, bg, title, border);
        return box;
    }

    fn previewLineCount(model: *EditorModel) usize {
        const preview = model.previewAlloc(model.allocator) catch return 0;
        defer model.allocator.free(preview);
        return countLines(preview);
    }

    fn countLines(text: []const u8) usize {
        if (text.len == 0) return 1;
        var count: usize = 1;
        for (text) |ch| {
            if (ch == '\n') count += 1;
        }
        if (text[text.len - 1] == '\n' and count > 1) count -= 1;
        return count;
    }

    fn drawPreviewPane(
        win: vaxis.Window,
        arena: std.mem.Allocator,
        model: *EditorModel,
        x: u16,
        y: u16,
        w: u16,
        h: u16,
        theme: tui.tokens.Theme,
        bg: tui.tokens.Rgb,
        compact_header: bool,
    ) Error!void {
        if (w < 4 or h < 4) return;
        const inner_x = x + 2;
        const inner_w = w - 4;
        const theme_bg = bg;
        _ = compact_header;
        const basename_raw = std.fs.path.basename(model.local_path);
        const basename = try clean(arena, if (basename_raw.len > 0) basename_raw else "sbxenv.yaml");
        var header_x = inner_x;
        header_x += drawText(win, header_x, y + 1, basename, inner_w, theme.text_primary, theme_bg, true, false);
        if (model.isDirty()) {
            header_x += drawText(win, header_x, y + 1, " \u{25CF}", inner_w -| (header_x - inner_x), theme.warning, theme_bg, true, false);
        }
        const badge = if (model.templateName()) |tpl_name| blk: {
            const clean_tpl = try clean(arena, tpl_name);
            break :blk std.fmt.allocPrint(arena, " [tpl: {s}]", .{clean_tpl}) catch return error.OutOfMemory;
        } else " [standalone]";
        _ = drawText(win, header_x, y + 1, badge, inner_w -| (header_x - inner_x), theme.text_secondary, theme_bg, false, true);

        const preview = model.previewAlloc(model.allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return,
        };
        defer model.allocator.free(preview);
        const total_lines = countLines(preview);
        const content_top = y + 2;
        const content_bottom = y + h - 2;
        const rows: usize = if (content_bottom > content_top) content_bottom - content_top else 0;
        const max_scroll = if (total_lines > rows) total_lines - rows else 0;
        if (model.preview_scroll > max_scroll) model.preview_scroll = max_scroll;
        const start = model.preview_scroll;

        var lines_it = std.mem.splitScalar(u8, preview, '\n');
        var line_idx: usize = 0;
        while (lines_it.next()) |raw_line| {
            if (line_idx >= start + rows) break;
            if (line_idx >= start) {
                const row: u16 = content_top + @as(u16, @intCast(line_idx - start));
                const clean_line = try clean(arena, raw_line);
                const gutter = std.fmt.allocPrint(arena, "{d: >3}", .{line_idx + 1}) catch return error.OutOfMemory;
                _ = drawText(win, inner_x, row, gutter, 3, theme.text_secondary, theme_bg, false, true);
                _ = drawText(win, inner_x + 3, row, "\u{2502}", 1, theme.border_subtle, theme_bg, false, false);
                const text_x = inner_x + 5;
                const text_w = if (inner_w > 5) inner_w - 5 else 0;
                const line = classifyLine(clean_line);
                if (line.class == .divider) {
                    _ = drawText(win, text_x, row, line.text, text_w, theme.accent, theme_bg, true, false);
                } else if (line.class == .comment) {
                    _ = drawText(win, text_x, row, line.text, text_w, theme.text_secondary, theme_bg, false, true);
                } else if (line.class == .key or line.class == .string or line.class == .literal) {
                    const split = @min(line.key_end, line.text.len);
                    const key_w = drawText(win, text_x, row, line.text[0..split], text_w, theme.accent, theme_bg, false, false);
                    if (split < line.text.len and key_w < text_w) {
                        const is_lock = std.mem.indexOf(u8, line.text, "writableEnvFiles") != null and std.mem.indexOf(u8, line.text, "false") != null;
                        const value_fg: tui.tokens.Rgb = if (is_lock) theme.success else switch (line.class) {
                            .key => theme.success,
                            .string => theme.success,
                            .literal => theme.warning,
                            else => theme.text_primary,
                        };
                        _ = drawText(win, text_x + key_w, row, line.text[split..], text_w - key_w, value_fg, theme_bg, false, is_lock);
                    }
                } else {
                    _ = drawText(win, text_x, row, line.text, text_w, theme.text_primary, theme_bg, false, false);
                }
            }
            line_idx += 1;
        }
    }

    fn drawSectionTabs(win: vaxis.Window, arena: std.mem.Allocator, model: *const EditorModel, x: u16, row: u16, w: u16, theme: tui.tokens.Theme, bg: tui.tokens.Rgb) Error!void {
        var col = x;
        inline for (.{ editor_model.Section.identity, editor_model.Section.options, editor_model.Section.network, editor_model.Section.runtime }) |sec| {
            const label = std.fmt.allocPrint(arena, "[{d}] {s}", .{ sec.index() + 1, sec.title() }) catch return error.OutOfMemory;
            const active = model.section == sec;
            const wrote = drawText(win, col, row, label, w -| (col - x), if (active) theme.accent else theme.text_secondary, bg, active, false);
            col += wrote + 2;
        }
    }

    fn drawSelectableRow(
        win: vaxis.Window,
        arena: std.mem.Allocator,
        x: u16,
        row: u16,
        w: u16,
        selected: bool,
        text: []const u8,
        fg: tui.tokens.Rgb,
        bg: tui.tokens.Rgb,
        theme: tui.tokens.Theme,
        bold: bool,
        dim: bool,
    ) void {
        _ = arena;
        var row_bg = bg;
        if (selected) {
            row_bg = theme.surface_selection;
            var px = x -| 1;
            while (px < x + w + 1 and px < win.width) : (px += 1) {
                win.writeCell(px, row, .{ .char = .{ .grapheme = " ", .width = 1 }, .style = .{ .bg = row_bg.toVaxis() } });
            }
        }
        _ = drawText(win, x, row, text, w, fg, row_bg, bold, dim);
    }

    fn drawFormSection(
        win: vaxis.Window,
        arena: std.mem.Allocator,
        model: *EditorModel,
        x: u16,
        top: u16,
        w: u16,
        rows: usize,
        theme: tui.tokens.Theme,
        bg: tui.tokens.Rgb,
    ) Error!void {
        if (rows == 0) return;
        model.setVisibleRows(rows);
        const total = model.rowCount();
        if (total > 0 and model.selected_row >= total) model.selected_row = total - 1;
        var entries_top = top;
        if (model.section == .runtime) {
            // Runtime sub-tab bar.
            var tab_x = x;
            for (editor_model.RuntimeTab.all) |tab| {
                const active = model.runtime_tab == tab;
                const label = std.fmt.allocPrint(arena, "{s}{s}{s}", .{
                    if (active) "[" else " ",
                    tab.label(),
                    if (active) "]" else " ",
                }) catch return error.OutOfMemory;
                const wrote = drawText(win, tab_x, top, label, w -| (tab_x - x), if (active) theme.accent else theme.text_secondary, bg, active, false);
                tab_x += wrote + 1;
            }
            entries_top = top + 1;
        }
        const list_rows: usize = if (rows > entries_top - top) rows - (entries_top - top) else 1;
        const start = if (total > list_rows and model.selected_row >= list_rows)
            @min(model.selected_row - list_rows + 1, total - list_rows)
        else
            0;
        model.form_scroll = start;

        var idx: usize = 0;
        while (idx < list_rows and start + idx < total) : (idx += 1) {
            const row_index = start + idx;
            const row: u16 = entries_top + @as(u16, @intCast(idx));
            const selected = row_index == model.selected_row;
            const line = try formatFormRow(arena, model, row_index, selected, theme);
            const fg = line.fg;
            drawSelectableRow(win, arena, x, row, w, selected, line.text, fg, bg, theme, selected, line.dim);
        }
    }

    const FormLine = struct { text: []const u8, fg: tui.tokens.Rgb, dim: bool = false };

    fn formatFormRow(arena: std.mem.Allocator, model: *const EditorModel, index: usize, selected: bool, theme: tui.tokens.Theme) Error!FormLine {
        const marker: []const u8 = if (selected) "\u{25B8} " else "  ";
        switch (model.section) {
            .identity => {
                switch (index) {
                    0 => {
                        const val = model.name();
                        const clean_val0 = try clean(arena, if (val.len > 0) val else "(derived)");
                        return .{ .text = std.fmt.allocPrint(arena, "{s}Name        [ {s} ]", .{ marker, clean_val0 }) catch return error.OutOfMemory, .fg = theme.text_primary };
                    },
                    1 => {
                        const clean_agent = try clean(arena, model.agent());
                        return .{ .text = std.fmt.allocPrint(arena, "{s}Agent       [ {s} ]", .{ marker, clean_agent }) catch return error.OutOfMemory, .fg = theme.text_primary };
                    },
                    2 => {
                        const label = if (model.templateName()) |tpl| blk: {
                            const clean_tpl = try clean(arena, tpl);
                            break :blk std.fmt.allocPrint(arena, "{s}Template    [Override (inherit: {s})]  [t] swap", .{ marker, clean_tpl }) catch return error.OutOfMemory;
                        } else std.fmt.allocPrint(arena, "{s}Template    [Standalone (copy/blank)]  [t] swap", .{marker}) catch return error.OutOfMemory;
                        return .{ .text = label, .fg = theme.accent };
                    },
                    3 => {
                        const clean_ws = try clean(arena, model.workspacePath());
                        return .{ .text = std.fmt.allocPrint(arena, "{s}Workspace   Path [ {s} ]", .{ marker, clean_ws }) catch return error.OutOfMemory, .fg = theme.text_primary };
                    },
                    4 => {
                        const check: []const u8 = if (model.workspaceClone()) "[x]" else "[ ]";
                        return .{ .text = std.fmt.allocPrint(arena, "{s}Clone repo  {s} Isolated in-container git clone", .{ marker, check }) catch return error.OutOfMemory, .fg = if (model.workspaceClone()) theme.success else theme.text_primary };
                    },
                    else => {
                        const local_count = model.localMountCount();
                        const mi = index - 5;
                        if (mi < local_count) {
                            const mounts = model.mounts(arena) catch return error.OutOfMemory;
                            if (mi < mounts.len) {
                                const m = mounts[mi];
                                const clean_path = try clean(arena, m.path);
                                const ro: []const u8 = if (m.read_only) "[RO]" else "[RW]";
                                const fg = if (m.read_only) theme.success else theme.warning;
                                if (m.target) |t| {
                                    const clean_t = try clean(arena, t);
                                    return .{ .text = std.fmt.allocPrint(arena, "{s}{s} \u{2192} {s}  {s}  (local)", .{ marker, clean_path, clean_t, ro }) catch return error.OutOfMemory, .fg = fg };
                                }
                                return .{ .text = std.fmt.allocPrint(arena, "{s}{s}  {s}  (local)", .{ marker, clean_path, ro }) catch return error.OutOfMemory, .fg = fg };
                            }
                        }
                        const inherited = model.inheritedMounts(arena) catch return error.OutOfMemory;
                        const ii = mi - local_count;
                        if (ii < inherited.len) {
                            const m = inherited[ii];
                            const clean_path = try clean(arena, m.path);
                            const tpl_label = try clean(arena, model.templateName() orelse "template");
                            const ro: []const u8 = if (m.read_only) "[RO]" else "[RW]";
                            return .{ .text = std.fmt.allocPrint(arena, "{s}{s}  {s}  (tpl: {s})", .{ marker, clean_path, ro, tpl_label }) catch return error.OutOfMemory, .fg = theme.text_secondary, .dim = true };
                        }
                        return .{ .text = marker, .fg = theme.text_primary };
                    },
                }
            },
            .options => {
                const rows = [_][]const u8{ "CPUs", "Memory", "Skills mode", "[k] Manage Skills Store", "Policy Profile", "Pull Policy", "Custom Template Image", "FUSE access", "Writable Env Files" };
                const key = [_][]const u8{ "cpus", "memory", "skills", "", "profile", "pullPolicy", "template", "fuse", "writableEnvFiles" };
                if (index >= rows.len) return .{ .text = marker, .fg = theme.text_primary };
                const value_raw = if (index == 8) "false" else model.optionValue(key[index]);
                const inherited = if (index < 8 and model.optionValue(key[index]) == null) model.inheritedOption(key[index]) else null;
                if (index == 8) {
                    return .{ .text = std.fmt.allocPrint(arena, "{s}writableEnvFiles: false [LOCKED]", .{marker}) catch return error.OutOfMemory, .fg = theme.success, .dim = true };
                }
                if (index == 3) {
                    return .{ .text = std.fmt.allocPrint(arena, "{s}[k] Manage Skills Store", .{marker}) catch return error.OutOfMemory, .fg = theme.accent };
                }
                if (index == 2) {
                    const cur = model.optionValue("skills") orelse "off";
                    const inherit = if (inherited) |inh| blk: {
                        const ci = try clean(arena, inh);
                        break :blk std.fmt.allocPrint(arena, "  (tpl: {s})", .{ci}) catch return error.OutOfMemory;
                    } else "";
                    return .{ .text = std.fmt.allocPrint(arena, "{s}Skills mode [ {s} ]  Left/Right/Space cycle  [k] Manage{s}", .{ marker, cur, inherit }) catch return error.OutOfMemory, .fg = theme.text_primary };
                }
                if (index == 5) {
                    const cur = model.optionValue("pullPolicy") orelse "default";
                    return .{ .text = std.fmt.allocPrint(arena, "{s}Pull Policy [ {s} ]  Left/Right cycle", .{ marker, cur }) catch return error.OutOfMemory, .fg = theme.text_primary };
                }
                if (index == 7) {
                    const cur = model.optionValue("fuse") orelse "false";
                    const check: []const u8 = if (std.mem.eql(u8, cur, "true")) "[x]" else "[ ]";
                    return .{ .text = std.fmt.allocPrint(arena, "{s}FUSE access {s}", .{ marker, check }) catch return error.OutOfMemory, .fg = theme.text_primary };
                }
                const clean_val = try clean(arena, value_raw orelse "");
                if (inherited) |inh| {
                    const clean_inh = try clean(arena, inh);
                    return .{ .text = std.fmt.allocPrint(arena, "{s}{s} [ {s} ]  (tpl: {s})", .{ marker, rows[index], clean_val, clean_inh }) catch return error.OutOfMemory, .fg = theme.text_primary };
                }
                return .{ .text = std.fmt.allocPrint(arena, "{s}{s} [ {s} ]", .{ marker, rows[index], clean_val }) catch return error.OutOfMemory, .fg = theme.text_primary };
            },
            .network => {
                if (index == 0) {
                    const profile = model.optionValue("profile") orelse "(unset)";
                    const clean_p = try clean(arena, profile);
                    return .{ .text = std.fmt.allocPrint(arena, "{s}Governance Profile: {s}", .{ marker, clean_p }) catch return error.OutOfMemory, .fg = theme.text_secondary };
                }
                const pidx = index - 1;
                const pol = model.policies();
                const local_total = pol.total();
                if (pidx < local_total) {
                    const decision: []const u8 = if (pidx < pol.allow.len) "[ALLOW]" else "[DENY]";
                    const host_raw = if (pidx < pol.allow.len) pol.allow[pidx] else pol.deny[pidx - pol.allow.len];
                    const clean_host = try clean(arena, host_raw);
                    return .{
                        .text = std.fmt.allocPrint(arena, "{s}{s} {s}  (local)", .{ marker, decision, clean_host }) catch return error.OutOfMemory,
                        .fg = if (pidx < pol.allow.len) theme.success else theme.danger,
                    };
                }
                const inherited = model.inheritedPolicies();
                const inherited_total: usize = if (inherited) |inh| inh.total() else 0;
                if (inherited) |inh| {
                    const ipidx = pidx - local_total;
                    if (ipidx < inh.total()) {
                        const decision: []const u8 = if (ipidx < inh.allow.len) "[ALLOW]" else "[DENY]";
                        const host_raw = if (ipidx < inh.allow.len) inh.allow[ipidx] else inh.deny[ipidx - inh.allow.len];
                        const clean_host = try clean(arena, host_raw);
                        const tpl_label = try clean(arena, model.templateName() orelse "template");
                        return .{
                            .text = std.fmt.allocPrint(arena, "{s}{s} {s}  (tpl: {s})", .{ marker, decision, clean_host, tpl_label }) catch return error.OutOfMemory,
                            .fg = if (ipidx < inh.allow.len) theme.success else theme.danger,
                            .dim = true,
                        };
                    }
                }
                const effective = model.effectivePolicies();
                const eidx = pidx - local_total - inherited_total;
                if (eidx < effective.len) {
                    const eff_pol = effective[eidx];
                    const decision: []const u8 = if (eff_pol.allow) "[ALLOW]" else "[DENY]";
                    const clean_host = try clean(arena, eff_pol.host);
                    return .{
                        .text = std.fmt.allocPrint(arena, "{s}{s} {s}  ({s})", .{ marker, decision, clean_host, eff_pol.source }) catch return error.OutOfMemory,
                        .fg = if (eff_pol.allow) theme.success else theme.danger,
                        .dim = true,
                    };
                }
                return .{ .text = marker, .fg = theme.text_primary };
            },
            .runtime => {
                switch (model.runtime_tab) {
                    .env => {
                        const entries = model.envEntries(arena) catch return error.OutOfMemory;
                        if (index >= entries.len) return .{ .text = marker, .fg = theme.text_primary };
                        const e = entries[index];
                        const ck = try clean(arena, e.key);
                        const cv = try clean(arena, e.value);
                        return .{ .text = std.fmt.allocPrint(arena, "{s}{s}={s}", .{ marker, ck, cv }) catch return error.OutOfMemory, .fg = theme.text_primary };
                    },
                    .ports => {
                        const list = model.ports(arena) catch return error.OutOfMemory;
                        if (index >= list.len) return .{ .text = marker, .fg = theme.text_primary };
                        const p = list[index];
                        const sb = try clean(arena, p.sandbox);
                        const proto = try clean(arena, p.protocol orelse "tcp");
                        if (p.host) |h| {
                            const ch = try clean(arena, h);
                            const ip = try clean(arena, p.host_ip orelse "127.0.0.1");
                            return .{ .text = std.fmt.allocPrint(arena, "{s}{s}:{s} \u{2192} {s}/{s}", .{ marker, ip, ch, sb, proto }) catch return error.OutOfMemory, .fg = theme.text_primary };
                        }
                        return .{ .text = std.fmt.allocPrint(arena, "{s}{s}/{s}", .{ marker, sb, proto }) catch return error.OutOfMemory, .fg = theme.text_primary };
                    },
                    .kits => {
                        const list = model.kits(arena) catch return error.OutOfMemory;
                        if (index >= list.len) return .{ .text = marker, .fg = theme.text_primary };
                        const ks = try clean(arena, list[index].source);
                        return .{ .text = std.fmt.allocPrint(arena, "{s}- {s}", .{ marker, ks }) catch return error.OutOfMemory, .fg = theme.text_primary };
                    },
                    .secrets => {
                        const list = model.secrets(arena) catch return error.OutOfMemory;
                        if (index >= list.len) return .{ .text = marker, .fg = theme.text_primary };
                        const s = list[index];
                        const svc = try clean(arena, s.service);
                        const val = try clean(arena, s.value);
                        const kind: []const u8 = if (s.kind == .command) "cmd" else "ref";
                        return .{ .text = std.fmt.allocPrint(arena, "{s}{s}  {s}: {s}", .{ marker, svc, kind, val }) catch return error.OutOfMemory, .fg = theme.text_primary };
                    },
                    .mcp => {
                        const list = model.mcpServers(arena) catch return error.OutOfMemory;
                        if (index >= list.len) return .{ .text = marker, .fg = theme.text_primary };
                        const s = list[index];
                        const sn = try clean(arena, s.name);
                        const dest = try clean(arena, s.command orelse s.url orelse "");
                        return .{ .text = std.fmt.allocPrint(arena, "{s}{s}  {s}", .{ marker, sn, dest }) catch return error.OutOfMemory, .fg = theme.text_primary };
                    },
                }
            },
        }
    }

    fn drawEditorBase(self: *EditorDialogRenderer, win: vaxis.Window, dialog: *EditorDialog, arena: std.mem.Allocator, theme: tui.tokens.Theme) Error!void {
        _ = self;
        const bg = theme.surface_panel;
        const fg = theme.text_primary;
        win.fill(.{ .char = .{ .grapheme = " ", .width = 1 }, .style = .{ .fg = fg.toVaxis(), .bg = bg.toVaxis() } });
        if (win.width < 2 or win.height < 4) return;
        const narrow = win.width < 80;
        if (narrow) {
            drawPanelBorder(win, 0, 0, win.width, win.height, theme.border_dialog, bg, "sbxenv.yaml editor", theme.border_dialog);
            const badge = if (dialog.model.show_yaml_preview) "[Ctrl+P: Form]" else "[Ctrl+P: YAML Preview]";
            _ = drawText(win, 2, 1, badge, win.width - 4, theme.accent, bg, true, false);
            const body_top: u16 = 3;
            const footer_row: u16 = win.height - 2;
            const status_row: u16 = win.height - 3;
            const body_rows_i: i32 = @as(i32, status_row) - @as(i32, body_top);
            const body_rows: usize = if (body_rows_i > 0) @intCast(body_rows_i) else 1;
            if (dialog.model.show_yaml_preview) {
                try drawPreviewPane(win, arena, &dialog.model, 0, 0, win.width, win.height, theme, bg, true);
                const badge_x: u16 = if (win.width > badge.len + 4) win.width - 2 - @as(u16, @intCast(badge.len)) else 2;
                _ = drawText(win, badge_x, 1, badge, win.width -| badge_x -| 1, theme.accent, bg, true, false);
            } else {
                try drawFormSection(win, arena, &dialog.model, 2, body_top, win.width - 4, body_rows, theme, bg);
            }
            try drawStatusRow(win, arena, dialog, 2, status_row, win.width - 4, theme, bg);
            const footer_text = if (dialog.model.section == .runtime)
                "\u{2190}/\u{2192} or h/l sub-tab \u{00B7} Tab/Shift+Tab section \u{00B7} Ctrl+S save \u{00B7} Esc close"
            else
                "Tab/Shift+Tab section \u{00B7} \u{2191}/\u{2193} field \u{00B7} PgUp/PgDn preview \u{00B7} Ctrl+S save \u{00B7} Esc close";
            _ = drawText(win, 2, footer_row, footer_text, win.width - 4, theme.text_secondary, bg, false, false);
            return;
        }

        const right_w: u16 = @max(@as(u16, 24), @as(u16, @intCast((@as(u32, win.width) * 44) / 100)));
        const left_w: u16 = win.width - right_w;
        const right_x = left_w;
        drawPanelBorder(win, 0, 0, left_w, win.height, theme.border_dialog, bg, "", theme.border_dialog);
        drawPanelBorder(win, right_x, 0, right_w, win.height, theme.border_dialog, bg, "", theme.border_dialog);
        try drawSectionTabs(win, arena, &dialog.model, 2, 1, left_w - 4, theme, bg);
        try drawPreviewPane(win, arena, &dialog.model, right_x, 0, right_w, win.height, theme, bg, false);

        const body_top: u16 = 2;
        const footer_row: u16 = win.height - 2;
        const status_row: u16 = win.height - 3;
        const body_rows_i: i32 = @as(i32, status_row) - @as(i32, body_top);
        const body_rows: usize = if (body_rows_i > 0) @intCast(body_rows_i) else 1;
        try drawFormSection(win, arena, &dialog.model, 2, body_top, left_w - 4, body_rows, theme, bg);
        try drawStatusRow(win, arena, dialog, 2, status_row, left_w - 4, theme, bg);
        const footer_text = if (dialog.model.section == .runtime)
            "\u{2190}/\u{2192} or h/l sub-tab \u{00B7} Tab/Shift+Tab section \u{00B7} Ctrl+S save \u{00B7} Esc close"
        else
            "Tab/Shift+Tab section \u{00B7} \u{2191}/\u{2193} field \u{00B7} Ctrl+S save \u{00B7} Esc close";
        _ = drawText(win, 2, footer_row, footer_text, left_w - 4, theme.text_secondary, bg, false, false);
        _ = drawText(win, right_x + 2, footer_row, "YAML Preview (live \u{00B7} PgUp/PgDn)", right_w - 4, theme.text_secondary, bg, false, false);
    }

    fn drawStatusRow(win: vaxis.Window, arena: std.mem.Allocator, dialog: *EditorDialog, x: u16, row: u16, w: u16, theme: tui.tokens.Theme, bg: tui.tokens.Rgb) Error!void {
        if (dialog.model.inlineError()) |err_text| {
            const ce = try clean(arena, err_text);
            _ = drawText(win, x, row, ce, w, theme.danger, bg, true, false);
            return;
        }
        if (dialog.model.notice()) |notice_text| {
            const cn = try clean(arena, notice_text);
            _ = drawText(win, x, row, cn, w, theme.warning, bg, false, false);
            return;
        }
        if (dialog.model.section == .runtime) {
            const warning: ?[]const u8 = switch (dialog.model.runtime_tab) {
                .env => "Never place raw secrets in env; use secrets.* declarations.",
                .secrets => "Security notice: command secrets execute on the host. Static secret values are never written.",
                .mcp => "Security notice: command-backed MCP servers execute on the host.",
                else => null,
            };
            if (warning) |text| {
                _ = drawText(win, x, row, text, w, theme.warning, bg, false, false);
                return;
            }
        }
        _ = drawText(win, x, row, "\u{2713} Valid sbxenv.yaml \u{00B7} writableEnvFiles locked false", w, theme.success, bg, false, false);
    }

    fn drawTemplateInit(self: *EditorDialogRenderer, win: vaxis.Window, dialog: *EditorDialog, arena: std.mem.Allocator, theme: tui.tokens.Theme) Error!void {
        _ = self;
        const bg = theme.surface_panel;
        const fg = theme.text_primary;
        win.fill(.{ .char = .{ .grapheme = " ", .width = 1 }, .style = .{ .fg = fg.toVaxis(), .bg = bg.toVaxis() } });
        drawPanelBorder(win, 0, 0, win.width, win.height, theme.border_dialog, bg, "Initialize sbxenv.yaml \u{2014} Template Selection", theme.border_dialog);
        if (win.width < 8 or win.height < 8) return;
        const inner_x: u16 = 2;
        const inner_w = win.width - 4;
        const footer_row = win.height - 2;
        const status_row = win.height - 3;
        const body_top: u16 = 2;
        const list_bottom = status_row;
        const list_rows: usize = if (list_bottom > body_top) list_bottom - body_top else 1;
        const discovery = if (dialog.template_discovery) |*d| d else return;
        const left_w = @min(@max(@as(u16, 24), inner_w / 2), inner_w -| 2);
        const right_x = inner_x + left_w + 1;
        const right_w = if (right_x < win.width - 1) (win.width - 1) - right_x else 0;
        var sep_row = body_top;
        while (sep_row < status_row) : (sep_row += 1) {
            _ = drawText(win, inner_x + left_w, sep_row, "\u{2502}", 1, theme.border_subtle, bg, false, false);
        }
        if (discovery.items.len == 0) {
            _ = drawText(win, inner_x, body_top, "No templates available (Minimal blank only)", inner_w, theme.text_secondary, bg, false, false);
        }
        for (discovery.items, 0..) |*cand, i| {
            if (i >= list_rows) break;
            const selected = i == dialog.template_selected;
            const line = std.fmt.allocPrint(arena, "{s}{s}", .{ if (selected) "> " else "  ", cand.display_name }) catch return error.OutOfMemory;
            drawSelectableRow(win, arena, inner_x, body_top + @as(u16, @intCast(i)), left_w, selected, line, if (selected) theme.warning else fg, bg, theme, selected, false);
        }
        if (right_w > 2) {
            if (dialog.selectedTemplate()) |cand| {
                var lines_it = std.mem.splitScalar(u8, cand.preview, '\n');
                var li: usize = 0;
                while (lines_it.next()) |raw_line| {
                    if (li >= list_rows) break;
                    const cl = try clean(arena, raw_line);
                    _ = drawText(win, right_x, body_top + @as(u16, @intCast(li)), cl, right_w, theme.text_secondary, bg, false, false);
                    li += 1;
                }
            }
        }
        const mode_label = if (dialog.template_mode == .override) "[Override]" else "[Copy]";
        const agent_text = try clean(arena, dialog.cli_agent orelse dialog.default_agent);
        if (dialog.model.inlineError()) |err_text| {
            const ce = try clean(arena, err_text);
            _ = drawText(win, inner_x, status_row, ce, inner_w, theme.danger, bg, true, false);
        } else {
            const badge = std.fmt.allocPrint(arena, "{s}  agent: {s}", .{ mode_label, agent_text }) catch return error.OutOfMemory;
            _ = drawText(win, inner_x, status_row, badge, inner_w, theme.success, bg, true, false);
        }
        _ = drawText(win, inner_x, footer_row, "Up/Down move  Tab/Shift+Tab override/copy  Enter select  Esc cancel (zero writes)", inner_w, theme.text_secondary, bg, false, false);
    }

    fn drawInputForm(self: *EditorDialogRenderer, win: vaxis.Window, dialog: *EditorDialog, arena: std.mem.Allocator, theme: tui.tokens.Theme) Error!void {
        _ = self;
        const bg = theme.surface_panel;
        const title: []const u8 = switch (dialog.form.kind) {
            .text => switch (dialog.form.target) {
                .name => "Edit Name",
                .agent => "Edit Agent",
                .workspace_path => "Edit Workspace Path",
                .cpus => "Edit CPUs",
                .memory => "Edit Memory",
                .profile => "Edit Policy Profile",
                .template_image => "Edit Custom Template Image",
            },
            .env => "Add Environment Variable",
            .port => "Add Port Mapping",
            .kit => "Add Kit",
            .secret_command => "Add Command Secret",
            .secret_ref => "Add Ref Secret",
            .mcp => "Add MCP Server",
            .mount => if (dialog.form.edit_index != null) "Edit Workspace Mount" else "Add Workspace Mount",
            .policy => if (dialog.form.decision == .allow) "Add Allow Policy" else "Add Deny Policy",
        };
        const box = drawModalBox(win, theme.border_dialog, bg, title) orelse return;
        const lines = [_][]const u8{
            switch (dialog.form.kind) {
                .text => switch (dialog.form.target) {
                    .name => "Name",
                    .agent => "Agent",
                    .workspace_path => "Host path",
                    .cpus => "CPUs (0 = auto)",
                    .memory => "Memory (512m, 4g, 8g; empty = auto)",
                    .profile => "Profile",
                    .template_image => "Template image",
                },
                .env => "Key",
                .port => "Sandbox port (1..65535)",
                .kit => "Kit ref",
                .secret_command => "Service",
                .secret_ref => "Service",
                .mcp => "Name",
                .mount => "Host path",
                .policy => "Host",
            },
            switch (dialog.form.kind) {
                .env => "Value",
                .port => "Host port (optional)",
                .secret_command => "Host command",
                .secret_ref => "Ref",
                .mcp => "Command (optional)",
                .mount => "Container target (optional)",
                else => "",
            },
            switch (dialog.form.kind) {
                .port => "Host IP (optional)",
                .secret_command => "Refresh (55m default / on-demand)",
                .mcp => "URL (optional, http/https)",
                .mount => "read only (:ro)  [Space toggles]",
                else => "",
            },
            switch (dialog.form.kind) {
                .port => "Protocol (tcp/udp, default tcp)",
                else => "",
            },
        };
        const field_names = [_][]const u8{ lines[0], lines[1], lines[2], lines[3] };
        const max_field = dialog.form.fieldCount();
        for (0..max_field) |i| {
            const row: u16 = 2 + @as(u16, @intCast(i));
            if (row + 2 >= box.height) break;
            const label = field_names[i];
            if (dialog.form.kind == .mount and i == 2) {
                const check = if (dialog.form.read_only) "[x]" else "[ ]";
                const line = std.fmt.allocPrint(arena, "{s}{s}  {s}", .{ if (dialog.form.field == i) "> " else "  ", label, check }) catch return error.OutOfMemory;
                _ = drawText(box, 2, row, line, box.width - 4, if (dialog.form.field == i) theme.accent else theme.text_primary, bg, dialog.form.field == i, false);
            } else {
                const value = try clean(arena, dialog.form.text(i));
                const line = std.fmt.allocPrint(arena, "{s}{s}: {s}{s}", .{
                    if (dialog.form.field == i) "> " else "  ",
                    label,
                    value,
                    if (dialog.form.field == i) "_" else "",
                }) catch return error.OutOfMemory;
                _ = drawText(box, 2, row, line, box.width - 4, if (dialog.form.field == i) theme.accent else theme.text_primary, bg, dialog.form.field == i, false);
            }
        }
        if (dialog.model.inlineError()) |err_text| {
            const ce = try clean(arena, err_text);
            _ = drawText(box, 2, box.height - 3, ce, box.width - 4, theme.danger, bg, true, false);
        }
        _ = drawText(box, 2, box.height - 2, "Tab/Shift+Tab field \u{00B7} Enter commit \u{00B7} Esc cancel", box.width - 4, theme.text_secondary, bg, false, false);
    }

    fn drawProfilePicker(self: *EditorDialogRenderer, win: vaxis.Window, dialog: *EditorDialog, arena: std.mem.Allocator, theme: tui.tokens.Theme) Error!void {
        _ = self;
        const bg = theme.surface_panel;
        const box = drawModalBox(win, theme.border_dialog, bg, "Select Policy Profile") orelse return;
        const total = dialog.profilePickerRowCount();
        const list_rows: usize = if (box.height > 7) box.height - 7 else 1;
        const selected = @min(dialog.profile_picker_index, total - 1);
        const start = if (total > list_rows and selected >= list_rows)
            @min(selected - list_rows + 1, total - list_rows)
        else
            0;
        var idx: usize = 0;
        while (idx < list_rows and start + idx < total) : (idx += 1) {
            const row_idx = start + idx;
            const is_selected = row_idx == selected;
            const marker: []const u8 = if (is_selected) "\u{25B8} " else "  ";
            if (row_idx < dialog.policy_profiles.len) {
                const clean_name = try clean(arena, dialog.policy_profiles[row_idx]);
                const line = std.fmt.allocPrint(arena, "{s}{s}", .{ marker, clean_name }) catch return error.OutOfMemory;
                drawSelectableRow(box, arena, 2, 2 + @as(u16, @intCast(idx)), box.width - 4, is_selected, line, if (is_selected) theme.accent else theme.text_primary, bg, theme, is_selected, false);
            } else if (row_idx == dialog.policy_profiles.len) {
                const line = std.fmt.allocPrint(arena, "{s}(manual entry...)", .{marker}) catch return error.OutOfMemory;
                drawSelectableRow(box, arena, 2, 2 + @as(u16, @intCast(idx)), box.width - 4, is_selected, line, if (is_selected) theme.accent else theme.text_secondary, bg, theme, is_selected, true);
            } else {
                const line = std.fmt.allocPrint(arena, "{s}(unset)", .{marker}) catch return error.OutOfMemory;
                drawSelectableRow(box, arena, 2, 2 + @as(u16, @intCast(idx)), box.width - 4, is_selected, line, if (is_selected) theme.accent else theme.text_secondary, bg, theme, is_selected, true);
            }
        }
        if (dialog.model.inlineError()) |err_text| {
            const ce = try clean(arena, err_text);
            _ = drawText(box, 2, box.height - 4, ce, box.width - 4, theme.danger, bg, true, false);
        }
        _ = drawText(box, 2, box.height - 3, "Profiles from sbx policy profile ls --no-input --json", box.width - 4, theme.text_secondary, bg, false, false);
        _ = drawText(box, 2, box.height - 2, "Up/Down or j/k select \u{00B7} Enter apply \u{00B7} m manual \u{00B7} Esc cancel", box.width - 4, theme.accent, bg, true, false);
    }

    fn drawGuard(self: *EditorDialogRenderer, win: vaxis.Window, arena: std.mem.Allocator, theme: tui.tokens.Theme) Error!void {
        _ = self;
        _ = arena;
        const bg = theme.surface_panel;
        const box = drawModalBox(win, theme.border_danger, bg, "Unsaved Changes") orelse return;
        _ = drawText(box, 2, 2, "You have unsaved changes in sbxenv.yaml.", box.width - 4, theme.text_primary, bg, false, false);
        _ = drawText(box, 2, 4, "[s] Save & Close", box.width - 4, theme.success, bg, true, false);
        _ = drawText(box, 2, 5, "[d] Discard changes", box.width - 4, theme.danger, bg, false, false);
        _ = drawText(box, 2, 6, "[Esc] Stay in editor", box.width - 4, theme.text_secondary, bg, false, false);
    }

    fn drawRecreationConfirm(self: *EditorDialogRenderer, win: vaxis.Window, arena: std.mem.Allocator, theme: tui.tokens.Theme) Error!void {
        _ = self;
        _ = arena;
        const bg = theme.surface_panel;
        const box = drawModalBox(win, theme.border_danger, bg, "Confirm Sandbox Recreation") orelse return;
        const lines = [_][]const u8{
            "Creation fields can recreate now or save the files for the next launch.",
            "Lost: ephemeral container state, current agent session, open VM console PTY,",
            "      and static sandbox-scoped secrets (removed by sbx env rm).",
            "Preserved: host files, template header, other sbxenv.yaml sections,",
            "           and command secrets declared in sbxenv.yaml.",
            "",
            "[y]/Enter recreate now \u{00B7} [s] Save only (next launch) \u{00B7} Esc/n cancel",
        };
        for (lines, 0..) |line, i| {
            if (2 + i >= box.height - 1) break;
            _ = drawText(box, 2, 2 + @as(u16, @intCast(i)), line, box.width - 4, if (i == 0) theme.warning else theme.text_primary, bg, i == 0, false);
        }
    }

    fn drawPolicyConfirm(self: *EditorDialogRenderer, win: vaxis.Window, dialog: *EditorDialog, arena: std.mem.Allocator, theme: tui.tokens.Theme) Error!void {
        _ = self;
        const bg = theme.surface_panel;
        const box = drawModalBox(win, theme.border_dialog, bg, "Apply Policies Live?") orelse return;
        _ = drawText(box, 2, 2, "Saved .perithek.yaml atomically (sbxenv.yaml untouched).", box.width - 4, theme.text_primary, bg, false, false);
        const pol = dialog.model.policies();
        var r: u16 = 3;
        for (pol.allow) |host| {
            if (r + 3 >= box.height) break;
            const ch = try clean(arena, host);
            const line = std.fmt.allocPrint(arena, "[ALLOW] {s}", .{ch}) catch return error.OutOfMemory;
            _ = drawText(box, 2, r, line, box.width - 4, theme.success, bg, false, false);
            r += 1;
        }
        for (pol.deny) |host| {
            if (r + 3 >= box.height) break;
            const ch = try clean(arena, host);
            const line = std.fmt.allocPrint(arena, "[DENY] {s}", .{ch}) catch return error.OutOfMemory;
            _ = drawText(box, 2, r, line, box.width - 4, theme.danger, bg, false, false);
            r += 1;
        }
        _ = drawText(box, 2, box.height - 3, "Apply live via sbx policy allow/deny --sandbox <name> (no recreation).", box.width - 4, theme.text_secondary, bg, false, false);
        _ = drawText(box, 2, box.height - 2, "[y] Apply now  [n] Keep saved file  [Esc] Keep", box.width - 4, theme.accent, bg, true, false);
    }

    fn drawRecreating(self: *EditorDialogRenderer, win: vaxis.Window, dialog: *EditorDialog, arena: std.mem.Allocator, theme: tui.tokens.Theme) Error!void {
        _ = self;
        const bg = theme.surface_panel;
        const box = drawModalBox(win, theme.warning, bg, "Recreating Sandbox") orelse return;
        const state = &dialog.recreate_state;
        const current = state.nextStep();
        if (current) |step| {
            const line = std.fmt.allocPrint(arena, "[>] {s}", .{step.label()}) catch return error.OutOfMemory;
            _ = drawText(box, 2, 3, line, box.width - 4, theme.warning, bg, true, false);
        } else {
            _ = drawText(box, 2, 3, "Completing recreation...", box.width - 4, theme.success, bg, true, false);
        }
        _ = drawText(box, 2, 5, "Hot recreation in progress; Esc and shortcuts are disabled.", box.width - 4, theme.text_secondary, bg, false, false);
    }

    fn drawRecoveryError(self: *EditorDialogRenderer, win: vaxis.Window, dialog: *EditorDialog, arena: std.mem.Allocator, theme: tui.tokens.Theme) Error!void {
        _ = self;
        const bg = theme.surface_panel;
        const box = drawModalBox(win, theme.border_danger, bg, "Recreation Failed") orelse return;
        const err_text = dialog.recreate_state.error_text orelse "sandbox recreation failed";
        const ce = try clean(arena, err_text);
        _ = drawText(box, 2, 2, ce, box.width - 4, theme.danger, bg, true, false);
        _ = drawText(box, 2, 4, "Esc is disabled. [r] Retry failed step   [q] Exit", box.width - 4, theme.text_primary, bg, true, false);
    }

    fn drawSkillsOverlay(self: *EditorDialogRenderer, win: vaxis.Window, dialog: *EditorDialog, theme: tui.tokens.Theme) Error!void {
        _ = self;
        if (dialog.skills_dialog == null or dialog.skills_renderer == null) return;
        const bw: u16 = if (win.width > 10) @min(win.width - 4, 90) else win.width;
        const bh: u16 = if (win.height > 6) @min(win.height - 2, 24) else win.height;
        const bx: u16 = (win.width - bw) / 2;
        const by: u16 = (win.height - bh) / 2;
        const child = win.child(.{ .x_off = @intCast(bx), .y_off = @intCast(by), .width = bw, .height = bh });
        dialog.skills_renderer.?.drawIntoWindow(child, &dialog.skills_dialog.?) catch |log_err| security.log.warn("failed to draw skills dialog", log_err);
        _ = theme;
    }

    fn drawLoadError(self: *EditorDialogRenderer, win: vaxis.Window, message: []const u8) Error!void {
        if (win.width == 0 or win.height == 0) return;
        _ = self.arena.reset(.retain_capacity);
        const arena = self.arena.allocator();
        const theme = tui.tokens.activeTheme();
        const bg = theme.surface_panel;
        win.fill(.{ .char = .{ .grapheme = " ", .width = 1 }, .style = .{ .fg = theme.text_primary.toVaxis(), .bg = bg.toVaxis() } });
        const box = drawModalBox(win, theme.border_danger, bg, "Editor Load Error") orelse return;
        const ce = try clean(arena, message);
        _ = drawText(box, 2, 2, ce, box.width - 4, theme.danger, bg, true, false);
        _ = drawText(box, 2, 3, "Existing files were left untouched.", box.width - 4, theme.text_primary, bg, false, false);
        _ = drawText(box, 2, box.height - 2, "Press Esc or Enter to close", box.width - 4, theme.text_secondary, bg, false, false);
    }

    /// Draw the full editor or active modal overlay into `win`.
    /// @implements(FLD-EDT-001.I2#8fe2699d)
    /// @implements(FLD-EDT-001.I9#cf3ad5cb)
    pub fn drawIntoWindow(self: *EditorDialogRenderer, win: vaxis.Window, dialog: *EditorDialog) Error!void {
        if (win.width == 0 or win.height == 0) return;
        _ = self.arena.reset(.retain_capacity);
        const arena = self.arena.allocator();
        const theme = tui.tokens.activeTheme();
        if (dialog.layer == .template_init) {
            try self.drawTemplateInit(win, dialog, arena, theme);
            return;
        }
        try self.drawEditorBase(win, dialog, arena, theme);
        switch (dialog.layer) {
            .input_form => try self.drawInputForm(win, dialog, arena, theme),
            .profile_picker => try self.drawProfilePicker(win, dialog, arena, theme),
            .unsaved_guard => try self.drawGuard(win, arena, theme),
            .recreation_confirm => try self.drawRecreationConfirm(win, arena, theme),
            .policy_confirm => try self.drawPolicyConfirm(win, dialog, arena, theme),
            .recreating => try self.drawRecreating(win, dialog, arena, theme),
            .recovery_error => try self.drawRecoveryError(win, dialog, arena, theme),
            .skills_overlay => try self.drawSkillsOverlay(win, dialog, theme),
            else => {},
        }
    }
};

// ---------------------------------------------------------------------------
// Standalone `perithek edit` entry point and `terminal.cli.EnvEditor` adapter
// ---------------------------------------------------------------------------

/// Result returned from a standalone editor run to the CLI dispatcher.
pub const StandaloneResult = enum {
    exit_zero,
    exit_nonzero,
    run,
};

/// Options supplied by `perithek edit` CLI dispatch.
pub const StandaloneOptions = struct {
    io: std.Io,
    streams: terminal.cli.Streams,
    local_path: []const u8,
    templates_dir: ?[]const u8 = null,
    home: []const u8 = "",
    agents: []const []const u8 = &.{},
    cli_agent: ?[]const u8 = null,
    cli_name: ?[]const u8 = null,
    workdir_basename: []const u8 = "",
    env_map: ?*std.process.Environ.Map = null,
    backend: ?sandbox.backend.SbxBackend = null,
};

fn writeDiagFd(fd: c_int, text: []const u8) void {
    if (fd < 0) return;
    var off: usize = 0;
    while (off < text.len) {
        const rc = std.c.write(fd, text[off..].ptr, text.len - off);
        if (rc > 0) {
            off += @intCast(rc);
            continue;
        }
        if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
        return;
    }
}

const RawParsedKey = struct {
    state: enum { normal, escape, csi, ss3 } = .normal,
    csi_first: u16 = 0,
    csi_seen: bool = false,
    csi_private: bool = false,

    fn resetCsi(self: *RawParsedKey) void {
        self.csi_first = 0;
        self.csi_seen = false;
        self.csi_private = false;
    }

    fn feedByte(self: *RawParsedKey, allocator: std.mem.Allocator, byte: u8, out: *std.ArrayList(Key)) error{OutOfMemory}!void {
        switch (self.state) {
            .normal => try self.feedNormal(allocator, byte, out),
            .escape => {
                if (byte == '[') {
                    self.resetCsi();
                    self.state = .csi;
                } else if (byte == 'O') {
                    self.state = .ss3;
                } else if (byte == 0x1b) {
                    try out.append(allocator, .escape);
                    self.state = .escape;
                } else {
                    try out.append(allocator, .escape);
                    self.state = .normal;
                    try self.feedNormal(allocator, byte, out);
                }
            },
            .csi => {
                if (byte >= '0' and byte <= '9') {
                    if (!self.csi_seen and !self.csi_private) {
                        self.csi_seen = true;
                        const val = if (self.csi_first > 999) 9999 else self.csi_first * 10 + @as(u16, byte - '0');
                        self.csi_first = val;
                    }
                } else if (byte >= 0x3c and byte <= 0x3f) {
                    self.csi_private = true;
                } else if (byte == ';') {
                    // Ignore subsequent params; only first param matters here.
                } else if (byte >= 0x40 and byte <= 0x7e) {
                    switch (byte) {
                        'A' => if (!self.csi_private) try out.append(allocator, .up),
                        'B' => if (!self.csi_private) try out.append(allocator, .down),
                        'C' => if (!self.csi_private) try out.append(allocator, .right),
                        'D' => if (!self.csi_private) try out.append(allocator, .left),
                        'Z' => if (!self.csi_private) try out.append(allocator, .backtab),
                        '~' => if (!self.csi_private) {
                            switch (if (self.csi_seen) self.csi_first else 0) {
                                5 => try out.append(allocator, .page_up),
                                6 => try out.append(allocator, .page_down),
                                else => {},
                            }
                        },
                        else => {},
                    }
                    self.resetCsi();
                    self.state = .normal;
                }
            },
            .ss3 => {
                switch (byte) {
                    'A' => try out.append(allocator, .up),
                    'B' => try out.append(allocator, .down),
                    'C' => try out.append(allocator, .right),
                    'D' => try out.append(allocator, .left),
                    else => {},
                }
                self.state = .normal;
            },
        }
    }

    fn feedNormal(self: *RawParsedKey, allocator: std.mem.Allocator, byte: u8, out: *std.ArrayList(Key)) error{OutOfMemory}!void {
        switch (byte) {
            0x1b => self.state = .escape,
            '\t' => try out.append(allocator, .tab),
            '\r', '\n' => try out.append(allocator, .enter),
            0x7f, 0x08 => try out.append(allocator, .backspace),
            0x10 => try out.append(allocator, .ctrl_p),
            0x13 => try out.append(allocator, .ctrl_s),
            0x12 => try out.append(allocator, .ctrl_r),
            0x11 => try out.append(allocator, .ctrl_q),
            0x15 => try out.append(allocator, .ctrl_u),
            0x04 => try out.append(allocator, .ctrl_d),
            0x20...0x7e => try out.append(allocator, .{ .char = byte }),
            else => {},
        }
    }

    fn feed(self: *RawParsedKey, allocator: std.mem.Allocator, bytes: []const u8, out: *std.ArrayList(Key)) error{OutOfMemory}!void {
        for (bytes) |b| try self.feedByte(allocator, b, out);
    }

    fn pendingEscape(self: *const RawParsedKey) bool {
        return self.state == .escape;
    }

    fn finishEscape(self: *RawParsedKey, allocator: std.mem.Allocator, out: *std.ArrayList(Key)) error{OutOfMemory}!void {
        if (self.state == .escape) try out.append(allocator, .escape);
        self.state = .normal;
    }
};

const TermDims = struct { rows: u16, cols: u16 };

fn queryTermSize(fd: c_int, fallback_rows: u16, fallback_cols: u16) TermDims {
    var ws: std.posix.winsize = undefined;
    const ReqType = switch (builtin.os.tag) {
        .driverkit, .ios, .maccatalyst, .macos, .tvos, .visionos, .watchos => c_ulong,
        else => c_int,
    };
    const req: ReqType = @intCast(std.c.T.IOCGWINSZ);
    if (std.c.ioctl(fd, req, &ws) == 0 and ws.row > 0 and ws.col > 0) {
        return .{ .rows = ws.row, .cols = ws.col };
    }
    return .{ .rows = fallback_rows, .cols = fallback_cols };
}

const max_frame_write_retries: usize = 64;

fn writeFrameAll(fd: c_int, bytes: []const u8) bool {
    if (fd < 0) return false;
    var off: usize = 0;
    var retries: usize = 0;
    while (off < bytes.len) {
        const rc = std.c.write(fd, bytes[off..].ptr, bytes.len - off);
        if (rc > 0) {
            off += @intCast(rc);
            retries = 0;
            continue;
        }
        if (rc == 0) return false;
        const err = std.posix.errno(rc);
        if (err == .INTR) continue;
        if (err == .AGAIN) {
            if (retries >= max_frame_write_retries) return false;
            retries += 1;
            const ms: u64 = @min(@as(u64, 1) << @intCast(@min(retries, 4)), 10);
            var req = std.posix.timespec{ .sec = 0, .nsec = @intCast(ms * std.time.ns_per_ms) };
            _ = std.c.nanosleep(&req, null);
            continue;
        }
        return false;
    }
    return true;
}

fn renderEditorFrame(
    vx: *vaxis.Vaxis,
    renderer: *EditorDialogRenderer,
    dialog: *EditorDialog,
    frame_aw: *std.Io.Writer.Allocating,
) Error!void {
    const win = vx.window();
    try renderer.drawIntoWindow(win, dialog);
    vx.render(&frame_aw.writer) catch return error.OutOfMemory;
}

/// Runs the full-screen standalone editor (`perithek edit [path]`), preloading
/// and validating target YAML before entering alternate screen (`TRM-CLI-004`).
/// @implements(TRM-CLI-004.I2#3b5ee5cf)
/// @implements(TRM-CLI-004.I3#e77dd263)
/// @implements(TRM-CLI-004.I4#430c57f0)
/// @implements(TRM-CLI-004.I5#0812e101)
/// @implements(TRM-CLI-004.E3#cd892ce0)
pub fn runStandaloneEditor(allocator: std.mem.Allocator, options: StandaloneOptions) StandaloneResult {
    const model = EditorModel.init(allocator, options.io, .{
        .local_path = options.local_path,
        .templates_dir = options.templates_dir,
    }) catch |err| {
        switch (err) {
            error.OutOfMemory => writeDiagFd(options.streams.stderr_fd, "perithek: out of memory loading editor target\n"),
            error.MalformedYaml, error.InvalidSidecar, error.InvalidTemplate => writeDiagFd(options.streams.stderr_fd, "perithek: target file contains malformed YAML\n"),
            else => writeDiagFd(options.streams.stderr_fd, "perithek: failed to read target file\n"),
        }
        return .exit_nonzero;
    };
    return runEditorModel(allocator, options, model);
}

/// Runs the full-screen editor loop for a preloaded model (also used by the
/// startup template picker's `e` shortcut to prepopulate from a template).
pub fn runEditorModel(allocator: std.mem.Allocator, options: StandaloneOptions, model: EditorModel) StandaloneResult {
    var dialog = EditorDialog.initWithModel(allocator, options.io, model, .{
        .io = options.io,
        .local_path = options.local_path,
        .templates_dir = options.templates_dir,
        .home = options.home,
        .agents = options.agents,
        .cli_agent = options.cli_agent,
        .cli_name = options.cli_name,
        .workdir_basename = options.workdir_basename,
        .backend = options.backend,
        .session_mode = false,
    }) catch {
        writeDiagFd(options.streams.stderr_fd, "perithek: out of memory initializing editor\n");
        return .exit_nonzero;
    };
    defer dialog.deinit();

    var session = terminal.cli.TerminalSession.init(options.streams);
    var sig_guard = terminal.cli.SignalGuard.init() catch {
        writeDiagFd(options.streams.stderr_fd, "perithek: failed to install signal handlers\n");
        return .exit_nonzero;
    };
    defer sig_guard.deinit();
    session.enter(allocator, "perithek \u{00B7} edit") catch {
        writeDiagFd(options.streams.stderr_fd, "perithek: failed to enter host terminal session\n");
        return .exit_nonzero;
    };
    defer session.deinit();

    const dims = queryTermSize(options.streams.stdin_fd, 24, 80);
    var fallback_env_map = std.process.Environ.Map.init(allocator);
    defer fallback_env_map.deinit();
    const env_map_ptr = options.env_map orelse &fallback_env_map;
    var vx = vaxis.Vaxis.init(options.io, allocator, env_map_ptr, .{}) catch {
        writeDiagFd(options.streams.stderr_fd, "perithek: failed to initialize terminal renderer\n");
        return .exit_nonzero;
    };
    vx.state.alt_screen = true;
    var vx_scratch = std.Io.Writer.Allocating.init(allocator);
    var frame_aw = std.Io.Writer.Allocating.init(allocator);
    defer {
        vx.deinit(allocator, &vx_scratch.writer);
        frame_aw.deinit();
        vx_scratch.deinit();
    }
    var renderer = EditorDialogRenderer.init(allocator);
    defer renderer.deinit();

    vx.resize(allocator, &frame_aw.writer, .{
        .rows = dims.rows,
        .cols = dims.cols,
        .x_pixel = 0,
        .y_pixel = 0,
    }) catch return .exit_nonzero;
    frame_aw.writer.end = 0;
    renderEditorFrame(&vx, &renderer, &dialog, &frame_aw) catch return .exit_nonzero;
    if (!writeFrameAll(options.streams.stdout_fd, frame_aw.written())) return .exit_nonzero;
    frame_aw.writer.end = 0;

    var parser = RawParsedKey{};
    var keys: std.ArrayList(Key) = .empty;
    defer keys.deinit(allocator);

    while (!dialog.close_requested) {
        var fds = [_]std.posix.pollfd{
            .{ .fd = options.streams.stdin_fd, .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = sig_guard.readFd(), .events = std.posix.POLL.IN, .revents = 0 },
        };
        _ = std.posix.poll(&fds, 30) catch break;
        if (sig_guard.pendingSignal()) |_| {
            return .exit_zero;
        }
        var dirty = false;
        if (sig_guard.takeResizePending()) {
            const new_dims = queryTermSize(options.streams.stdin_fd, dims.rows, dims.cols);
            vx.resize(allocator, &frame_aw.writer, .{
                .rows = new_dims.rows,
                .cols = new_dims.cols,
                .x_pixel = 0,
                .y_pixel = 0,
            }) catch return .exit_nonzero;
            frame_aw.writer.end = 0;
            dirty = true;
        }
        if ((fds[0].revents & (std.posix.POLL.IN | std.posix.POLL.HUP | std.posix.POLL.ERR)) != 0) {
            var in_buf: [1024]u8 = undefined;
            const rc = std.c.read(options.streams.stdin_fd, &in_buf, in_buf.len);
            if (rc > 0) {
                parser.feed(allocator, in_buf[0..@intCast(rc)], &keys) catch return .exit_nonzero;
                if (parser.pendingEscape()) {
                    var esc_fds = [_]std.posix.pollfd{.{ .fd = options.streams.stdin_fd, .events = std.posix.POLL.IN, .revents = 0 }};
                    const ready = std.posix.poll(&esc_fds, 20) catch 0;
                    if (ready == 0 or (esc_fds[0].revents & std.posix.POLL.IN) == 0) {
                        parser.finishEscape(allocator, &keys) catch return .exit_nonzero;
                    }
                }
                for (keys.items) |key| {
                    dialog.handleKey(key, .host_user_key, null) catch |err| switch (err) {
                        error.OutOfMemory => return .exit_nonzero,
                        else => {},
                    };
                    if (dialog.close_requested) break;
                }
                keys.clearRetainingCapacity();
                dirty = true;
            } else if (rc == 0) {
                break;
            } else {
                const err = std.posix.errno(rc);
                if (err != .INTR and err != .AGAIN) break;
            }
        } else if (parser.pendingEscape()) {
            parser.finishEscape(allocator, &keys) catch return .exit_nonzero;
            for (keys.items) |key| {
                dialog.handleKey(key, .host_user_key, null) catch |log_err| security.log.warn("failed to handle editor key", log_err);
                if (dialog.close_requested) break;
            }
            keys.clearRetainingCapacity();
            dirty = true;
        }
        if (dirty and !dialog.close_requested) {
            renderEditorFrame(&vx, &renderer, &dialog, &frame_aw) catch return .exit_nonzero;
            if (!writeFrameAll(options.streams.stdout_fd, frame_aw.written())) return .exit_nonzero;
            frame_aw.writer.end = 0;
        }
    }
    if (dialog.run_requested) return .run;
    return .exit_zero;
}

/// Production `terminal.cli.EnvEditor` adapter wired by `src/main.zig`.
/// @implements(TRM-CLI-004#eefef4ce)
pub fn envEditor() terminal.cli.EnvEditor {
    return .{ .ctx = null, .vtable = &env_editor_vtable };
}

fn envEditorRun(
    _: ?*anyopaque,
    allocator: std.mem.Allocator,
    request: terminal.cli.EditRequest,
) terminal.cli.EditOutcome {
    const result = runStandaloneEditor(allocator, .{
        .io = request.io,
        .streams = request.streams,
        .local_path = request.target_path,
        .templates_dir = request.templates_dir,
        .home = request.home,
        .agents = request.agents,
        .cli_agent = request.cli_agent,
        .cli_name = request.cli_name,
        .workdir_basename = request.workdir_basename,
        .env_map = request.env_map,
        .backend = request.backend,
    });
    return switch (result) {
        .exit_zero => .{ .exit = 0 },
        .exit_nonzero => .{ .exit = 1 },
        .run => .run,
    };
}

const env_editor_vtable = terminal.cli.EnvEditor.VTable{ .run = envEditorRun };

// ---------------------------------------------------------------------------
// Session provider for live `Alt+H -> [e]` modal
// ---------------------------------------------------------------------------

pub const SessionEditorOptions = struct {
    io: std.Io,
    local_path: []const u8 = "./sbxenv.yaml",
    templates_dir: ?[]const u8 = null,
};

/// Session-scoped modal controller implementing `tui.session.DialogProvider`
/// for `Alt+H -> [e]` (`FLD-EDT-001.I8`, `TUI-NAV-001.I2`).
pub const SessionEditorDialog = struct {
    io: std.Io,
    local_path_buf: [512]u8 = @splat(0),
    local_path_len: usize = 0,
    templates_dir_buf: [max_path_bytes]u8 = @splat(0),
    templates_dir_len: usize = 0,
    has_templates_dir: bool = false,
    allocator: ?std.mem.Allocator = null,
    dialog: ?EditorDialog = null,
    renderer: ?EditorDialogRenderer = null,
    load_error_buf: [512]u8 = @splat(0),
    load_error_len: usize = 0,

    pub fn init(options: SessionEditorOptions) SessionEditorDialog {
        var self = SessionEditorDialog{ .io = options.io };
        const lp = if (options.local_path.len > 0 and options.local_path.len <= self.local_path_buf.len)
            options.local_path
        else
            "./sbxenv.yaml";
        @memcpy(self.local_path_buf[0..lp.len], lp);
        self.local_path_len = lp.len;
        if (options.templates_dir) |tdir| {
            if (tdir.len <= self.templates_dir_buf.len) {
                @memcpy(self.templates_dir_buf[0..tdir.len], tdir);
                self.templates_dir_len = tdir.len;
                self.has_templates_dir = true;
            }
        }
        return self;
    }

    pub fn deinit(self: *SessionEditorDialog) void {
        if (self.dialog) |*dialog| {
            dialog.deinit();
            self.dialog = null;
        }
        if (self.renderer) |*renderer| {
            renderer.deinit();
            self.renderer = null;
        }
        self.allocator = null;
    }

    fn localPath(self: *const SessionEditorDialog) []const u8 {
        return self.local_path_buf[0..self.local_path_len];
    }

    fn templatesDir(self: *const SessionEditorDialog) ?[]const u8 {
        if (!self.has_templates_dir) return null;
        return self.templates_dir_buf[0..self.templates_dir_len];
    }

    fn loadError(self: *const SessionEditorDialog) []const u8 {
        return self.load_error_buf[0..self.load_error_len];
    }

    fn clearLoadError(self: *SessionEditorDialog) void {
        self.load_error_len = 0;
    }

    fn setLoadError(self: *SessionEditorDialog, err: Error) void {
        const text: []const u8 = switch (err) {
            error.MalformedYaml => "sbxenv.yaml contains malformed YAML; existing files left untouched",
            error.InvalidSidecar => ".perithek.yaml contains malformed YAML or invalid schema; existing files left untouched",
            error.InvalidTemplate => "sbxenv.yaml references an invalid template; existing files left untouched",
            error.ReadFailed => "failed to read sbxenv.yaml; existing files left untouched",
            error.OutOfMemory => "out of memory loading sbxenv.yaml",
            else => "failed to load sbxenv.yaml; existing files left untouched",
        };
        const n = @min(text.len, self.load_error_buf.len);
        @memcpy(self.load_error_buf[0..n], text[0..n]);
        self.load_error_len = n;
    }

    fn ensureDialog(self: *SessionEditorDialog, host: *tui.session.DialogHost) Error!void {
        const alloc = if (self.allocator) |a| a else blk: {
            self.allocator = host.allocator;
            break :blk host.allocator;
        };
        if (self.dialog != null) return;
        const local_path = if (host.local_sbxenv_path.len > 0) host.local_sbxenv_path else self.localPath();
        const templates_dir = host.templates_dir orelse self.templatesDir();
        self.dialog = EditorDialog.init(alloc, self.io, .{
            .io = self.io,
            .local_path = local_path,
            .templates_dir = templates_dir,
            .sandbox_name = host.sandbox_name,
            .backend = host.backend,
            .session_mode = true,
        }) catch |err| {
            self.setLoadError(err);
            return err;
        };
        self.clearLoadError();
        if (self.renderer == null) self.renderer = EditorDialogRenderer.init(alloc);
    }

    fn open(self: *SessionEditorDialog, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        if (kind != .editor) return;
        self.clearLoadError();
        const preserve = if (self.dialog) |dialog|
            (dialog.layer == .recreating or dialog.layer == .recovery_error)
        else
            false;
        if (preserve) return;
        if (self.dialog) |*existing| {
            existing.deinit();
            self.dialog = null;
        }
        self.ensureDialog(host) catch return;
    }

    fn close(self: *SessionEditorDialog, kind: tui.focus.DialogKind) void {
        if (kind != .editor) return;
        self.clearLoadError();
        if (self.dialog) |*dialog| dialog.close();
    }

    fn key(self: *SessionEditorDialog, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, vkey: vaxis.Key) void {
        if (kind != .editor) return;
        if (self.load_error_len > 0) {
            const mapped = mapVaxisKey(vkey) orelse return;
            switch (mapped) {
                .escape, .enter => host.router.closeDialog() catch |log_err| security.log.warn("failed to close editor dialog", log_err),
                .char => |ch| if (ch == 'q' or ch == 'Q') host.router.closeDialog() catch |log_err| security.log.warn("failed to close editor dialog", log_err),
                else => {},
            }
            return;
        }
        self.ensureDialog(host) catch return;
        const mapped = mapVaxisKey(vkey) orelse return;
        if (self.dialog) |*dialog| {
            dialog.handleKey(mapped, .host_user_key, host) catch |err| switch (err) {
                error.OutOfMemory => {},
                else => {},
            };
            if (dialog.close_requested) {
                dialog.close_requested = false;
                host.router.closeDialog() catch |log_err| security.log.warn("failed to close editor dialog", log_err);
            }
        }
    }

    fn paste(self: *SessionEditorDialog, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, text: []const u8) void {
        if (kind != .editor) return;
        self.ensureDialog(host) catch return;
        if (self.dialog) |*dialog| dialog.handlePaste(text, .host_user_key) catch |log_err| security.log.warn("failed to handle editor paste", log_err);
    }

    fn event(_: *SessionEditorDialog, _: *tui.session.DialogHost, _: *const sandbox.backend.Event) void {}

    fn draw(self: *SessionEditorDialog, host: *tui.session.DialogHost, win: vaxis.Window, kind: tui.focus.DialogKind) bool {
        if (kind != .editor) return false;
        if (self.load_error_len > 0) {
            if (self.renderer == null) self.renderer = EditorDialogRenderer.init(host.allocator);
            if (self.renderer) |*renderer| {
                renderer.drawLoadError(win, self.loadError()) catch |log_err| security.log.warn("failed to draw editor load error", log_err);
                return true;
            }
            return false;
        }
        self.ensureDialog(host) catch {
            if (self.renderer == null) self.renderer = EditorDialogRenderer.init(host.allocator);
            if (self.renderer) |*renderer| {
                renderer.drawLoadError(win, self.loadError()) catch |log_err| security.log.warn("failed to draw editor load error", log_err);
                return true;
            }
            return false;
        };
        if (self.renderer) |*renderer| {
            if (self.dialog) |*dialog| {
                renderer.drawIntoWindow(win, dialog) catch |log_err| security.log.warn("failed to draw editor dialog", log_err);
                return true;
            }
        }
        return false;
    }

    fn layer(self: *SessionEditorDialog, kind: tui.focus.DialogKind) tui.focus.DialogLayer {
        if (kind != .editor) return .root;
        if (self.load_error_len > 0) return .root;
        const dialog = if (self.dialog) |*d| d else return .root;
        return switch (dialog.layer) {
            .editor => if (dialog.model.isDirty()) .nested else .root,
            .template_init => .root,
            .input_form, .profile_picker => .sub_form,
            .unsaved_guard, .recreation_confirm, .policy_confirm, .skills_overlay => .confirm,
            .recreating => .recreating,
            .recovery_error => .recovery_error,
        };
    }

    fn escapeSublayer(self: *SessionEditorDialog, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        _ = host;
        if (kind != .editor) return;
        if (self.dialog) |*dialog| dialog.escapeSublayer();
    }

    fn notice(self: *SessionEditorDialog, host: *tui.session.DialogHost, note: tui.router.Notice) void {
        if (note.dialog_kind) |kind| {
            if (kind != .editor) return;
        }
        if (self.dialog == null) return;
        const dialog = &self.dialog.?;
        switch (note.kind) {
            .recreation_retry => dialog.beginRetry(host) catch |log_err| security.log.warn("failed to retry recreation", log_err),
            else => {},
        }
    }

    fn tick(self: *SessionEditorDialog, host: *tui.session.DialogHost) void {
        const dialog = if (self.dialog) |*d| d else return;
        if (dialog.layer != .recreating) return;
        _ = dialog.stepRecreation(host) catch |log_err| security.log.warn("failed to advance recreation", log_err);
        if (dialog.layer != .recreating and dialog.close_requested) {
            dialog.close();
        }
    }

    pub fn provider(self: *SessionEditorDialog) tui.session.DialogProvider {
        return .{ .ctx = self, .vtable = &provider_vtable };
    }

    const provider_vtable = tui.session.DialogProvider.VTable{
        .open = openVtable,
        .close = closeVtable,
        .key = keyVtable,
        .paste = pasteVtable,
        .event = eventVtable,
        .draw = drawVtable,
        .layer = layerVtable,
        .escapeSublayer = escapeVtable,
        .notice = noticeVtable,
        .tick = tickVtable,
    };

    fn openVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        const self: *SessionEditorDialog = @ptrCast(@alignCast(ctx.?));
        self.open(host, kind);
    }
    fn closeVtable(ctx: ?*anyopaque, kind: tui.focus.DialogKind) void {
        const self: *SessionEditorDialog = @ptrCast(@alignCast(ctx.?));
        self.close(kind);
    }
    fn keyVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, vkey: vaxis.Key) void {
        const self: *SessionEditorDialog = @ptrCast(@alignCast(ctx.?));
        self.key(host, kind, vkey);
    }
    fn pasteVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, text: []const u8) void {
        const self: *SessionEditorDialog = @ptrCast(@alignCast(ctx.?));
        self.paste(host, kind, text);
    }
    fn eventVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, ev: *const sandbox.backend.Event) void {
        const self: *SessionEditorDialog = @ptrCast(@alignCast(ctx.?));
        self.event(host, ev);
    }
    fn drawVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, win: vaxis.Window, kind: tui.focus.DialogKind) bool {
        const self: *SessionEditorDialog = @ptrCast(@alignCast(ctx.?));
        return self.draw(host, win, kind);
    }
    fn layerVtable(ctx: ?*anyopaque, kind: tui.focus.DialogKind) tui.focus.DialogLayer {
        const self: *SessionEditorDialog = @ptrCast(@alignCast(ctx.?));
        return self.layer(kind);
    }
    fn escapeVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        const self: *SessionEditorDialog = @ptrCast(@alignCast(ctx.?));
        self.escapeSublayer(host, kind);
    }
    fn noticeVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, note: tui.router.Notice) void {
        const self: *SessionEditorDialog = @ptrCast(@alignCast(ctx.?));
        self.notice(host, note);
    }
    fn tickVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost) void {
        const self: *SessionEditorDialog = @ptrCast(@alignCast(ctx.?));
        self.tick(host);
    }
};

fn plainChar(vkey: vaxis.Key) ?u8 {
    if (vkey.mods.ctrl or vkey.mods.alt or vkey.mods.super or vkey.mods.meta) return null;
    if (vkey.text) |text| {
        if (text.len == 1 and text[0] >= 0x20 and text[0] < 0x7f) return text[0];
    }
    if (vkey.mods.shift) {
        if (vkey.shifted_codepoint) |shifted| {
            if (shifted >= 0x20 and shifted < 0x7f) return @intCast(shifted);
        }
        if (vkey.codepoint >= 'a' and vkey.codepoint <= 'z') return std.ascii.toUpper(@intCast(vkey.codepoint));
    }
    if (vkey.codepoint >= 0x20 and vkey.codepoint < 0x7f) return @intCast(vkey.codepoint);
    return null;
}

fn mapVaxisKey(vkey: vaxis.Key) ?Key {
    if (vkey.mods.ctrl) {
        const cp = if (vkey.codepoint < 128) @as(u8, @intCast(vkey.codepoint)) else 0;
        const text_ch: u8 = if (vkey.text) |t| (if (t.len == 1) t[0] else 0) else 0;
        const ch = if (text_ch != 0) std.ascii.toLower(text_ch) else std.ascii.toLower(cp);
        return switch (ch) {
            'p' => .ctrl_p,
            's' => .ctrl_s,
            'r' => .ctrl_r,
            'q' => .ctrl_q,
            'u' => .ctrl_u,
            'd' => .ctrl_d,
            else => null,
        };
    }
    if (vkey.codepoint == vaxis.Key.up) return .up;
    if (vkey.codepoint == vaxis.Key.down) return .down;
    if (vkey.codepoint == vaxis.Key.left) return .left;
    if (vkey.codepoint == vaxis.Key.right) return .right;
    if (vkey.codepoint == vaxis.Key.page_up) return .page_up;
    if (vkey.codepoint == vaxis.Key.page_down) return .page_down;
    if (vkey.codepoint == vaxis.Key.tab) return if (vkey.mods.shift) .backtab else .tab;
    if (vkey.codepoint == vaxis.Key.escape) return .escape;
    if (vkey.codepoint == vaxis.Key.enter or vkey.codepoint == vaxis.Key.kp_enter) return .enter;
    if (vkey.codepoint == vaxis.Key.backspace) return .backspace;
    if (plainChar(vkey)) |ch| return .{ .char = ch };
    return null;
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

fn rootWindow(screen: *vaxis.Screen) vaxis.Window {
    return .{
        .x_off = 0,
        .y_off = 0,
        .parent_x_off = 0,
        .parent_y_off = 0,
        .width = screen.width,
        .height = screen.height,
        .screen = screen,
    };
}

fn screenRow(allocator: std.mem.Allocator, screen: *vaxis.Screen, row: u16) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var col: u16 = 0;
    while (col < screen.width) : (col += 1) {
        const cell = screen.readCell(col, row).?;
        try out.appendSlice(allocator, cell.char.grapheme);
    }
    return out.toOwnedSlice(allocator);
}

fn screenContains(allocator: std.mem.Allocator, screen: *vaxis.Screen, needle: []const u8) !bool {
    var row: u16 = 0;
    while (row < screen.height) : (row += 1) {
        const text = try screenRow(allocator, screen, row);
        defer allocator.free(text);
        if (std.mem.indexOf(u8, text, needle) != null) return true;
    }
    return false;
}

fn findCell(screen: *vaxis.Screen, needle: []const u8) ?vaxis.Cell {
    if (needle.len == 0) return null;
    for (0..screen.height) |r| {
        for (0..screen.width) |c| {
            const cell = screen.readCell(@intCast(c), @intCast(r)).?;
            if (std.mem.eql(u8, cell.char.grapheme, needle)) return cell;
        }
    }
    return null;
}

test "FLD-EDT-001.I2 renders 56/44 split left 4-section WYSIWYG form and right YAML preview in active theme" {
    // @test(FLD-EDT-001.I2#8fe2699d)
    // @test(FLD-EDT-001.I3#899e9392)
    // @test(FLD-EDT-001.I5#66dcc409)
    // @test(FLD-EDT-001.I6#9d74e9d5)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/go.yaml",
        .data = "schemaVersion: 1\nagent: claude\nworkspace: .\ninheritedOnly: yes\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nname: api-dev\nagent: claude\nworkspace: .\nsandboxOptions:\n  memory: 8g\n  writableEnvFiles: false\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".perithek.yaml",
        .data = "schemaVersion: \"1\"\ntemplate: go.yaml\npolicies:\n  allow:\n    - proxy.golang.org\n",
    });
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const tdir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(tdir);
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{ .io = std.testing.io, .local_path = local, .templates_dir = tdir, .sandbox_name = "api-dev" });
    defer dialog.deinit();
    try dialog.model.setOptionValue("skills", "readonly");

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 30, .cols = 110, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "sbxenv.yaml"));
    try expect(try screenContains(allocator, &screen, "\u{25CF}"));
    try expect(try screenContains(allocator, &screen, "[tpl: go.yaml]"));
    try expect(try screenContains(allocator, &screen, ".perithek.yaml"));
    try expect(try screenContains(allocator, &screen, "proxy.golang.org"));
    try expect(try screenContains(allocator, &screen, "[1] Identity"));
    try expect(try screenContains(allocator, &screen, "[2] Options"));
    try expect(try screenContains(allocator, &screen, "[3] Network"));
    try expect(try screenContains(allocator, &screen, "[4] Runtime"));
    try expect(try screenContains(allocator, &screen, "Name"));
    dialog.model.selectSection(.options);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "writableEnvFiles: false [LOCKED]"));
    dialog.model.selectSection(.identity);
    try dialog.renderIntoWindow(rootWindow(&screen));
    // Split geometry: left form pane border at col 0 (56% -> 62 cols), right YAML preview border at col 62 (44% -> 48 cols).
    try expectEqualStrings("\u{256D}", screen.readCell(0, 0).?.char.grapheme);
    try expectEqualStrings("\u{256D}", screen.readCell(62, 0).?.char.grapheme);
    // Section tabs live in the left pane and YAML filename header lives in the right pane.
    const row1 = try screenRow(allocator, &screen, 1);
    defer allocator.free(row1);
    const tabs_pos = std.mem.indexOf(u8, row1, "[1] Identity") orelse return error.TestUnexpectedResult;
    const preview_pos = std.mem.indexOf(u8, row1, "sbxenv.yaml") orelse return error.TestUnexpectedResult;
    try expect(tabs_pos < preview_pos);
    const theme = tui.tokens.activeTheme();
    try expectEqual(theme.border_dialog.toVaxis(), screen.readCell(0, 0).?.style.fg);
    // Right preview pane uses theme syntax colors for YAML keys/strings/numbers.
    var saw_accent_key = false;
    var saw_success_value = false;
    var saw_warning_number = false;
    for (0..screen.height) |r| {
        for (62..screen.width) |c| {
            const cell = screen.readCell(@intCast(c), @intCast(r)).?;
            if (std.mem.eql(u8, cell.char.grapheme, "s") and cell.style.fg.eql(theme.accent.toVaxis())) saw_accent_key = true;
            if (std.mem.eql(u8, cell.char.grapheme, "\"") and cell.style.fg.eql(theme.success.toVaxis())) saw_success_value = true;
            if (std.mem.eql(u8, cell.char.grapheme, "8") and cell.style.fg.eql(theme.warning.toVaxis())) saw_warning_number = true;
        }
    }
    try expect(saw_accent_key);
    try expect(saw_success_value);
    try expect(saw_warning_number);

    // Theme switch updates rendered tokens.
    const previous = tui.tokens.activeTheme();
    defer tui.tokens.setActiveTheme(previous);
    tui.tokens.setActiveTheme(tui.tokens.light_theme);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expectEqual(tui.tokens.light_theme.border_dialog.toVaxis(), screen.readCell(0, 0).?.style.fg);
    try expectEqual(tui.tokens.light_theme.surface_panel.toVaxis(), screen.readCell(5, 5).?.style.bg);
}

test "FLD-EDT-001.I2 narrow terminals show Form with Ctrl+P YAML Preview toggle" {
    // @test(FLD-EDT-001.I2#8fe2699d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{ .io = std.testing.io, .local_path = local });
    defer dialog.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 79, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "[Ctrl+P: YAML Preview]"));
    try expect(try screenContains(allocator, &screen, "Name"));
    try expect(!try screenContains(allocator, &screen, "proxy.golang.org"));
    try dialog.handleKey(.ctrl_p, .host_user_key, null);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "[Ctrl+P: Form]"));
    try expect(try screenContains(allocator, &screen, "schemaVersion"));
    try dialog.handleKey(.ctrl_p, .host_user_key, null);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "Name"));
}

test "FLD-EDT-001.I2 I3 PageUp and PageDown scroll only the YAML preview without leaving field" {
    // @test(FLD-EDT-001.I2#8fe2699d)
    // @test(FLD-EDT-001.I3#899e9392)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    Investigation: {
        const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
        defer allocator.free(local);
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(allocator);
        try list.appendSlice(allocator, "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n");
        try list.appendSlice(allocator, "ports:\n");
        for (0..60) |i| {
            const line = try std.fmt.allocPrint(allocator, "  - sandbox: \"{d}\"\n", .{8000 + i});
            defer allocator.free(line);
            try list.appendSlice(allocator, line);
        }
        try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = list.items });
        var dialog = try EditorDialog.init(allocator, std.testing.io, .{ .io = std.testing.io, .local_path = local });
        defer dialog.deinit();
        var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
        defer screen.deinit(allocator);
        try dialog.renderIntoWindow(rootWindow(&screen));
        const row_before = dialog.model.selected_row;
        try dialog.handleKey(.page_down, .host_user_key, null);
        try dialog.renderIntoWindow(rootWindow(&screen));
        try expect(dialog.model.preview_scroll > 0);
        try expectEqual(row_before, dialog.model.selected_row);
        const scrolled = dialog.model.preview_scroll;
        try dialog.handleKey(.page_up, .host_user_key, null);
        try expect(dialog.model.preview_scroll < scrolled);
        break :Investigation;
    }
}

test "FLD-EDT-001.I1 template initialization view appears when target file is absent" {
    // @test(FLD-EDT-001.I1#97f8f911)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/go.yaml", .data = "schemaVersion: 1\nagent: claude\nworkspace: .\nkits:\n  - go\n" });
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const tdir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(tdir);
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{
        .io = std.testing.io,
        .local_path = local,
        .templates_dir = tdir,
        .agents = &.{"claude"},
        .workdir_basename = "app",
    });
    defer dialog.deinit();
    try expectEqual(Layer.template_init, dialog.layer);
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "Template Selection"));
    try expect(try screenContains(allocator, &screen, "go.yaml"));
    try expect(try screenContains(allocator, &screen, "Minimal blank"));
    try expect(try screenContains(allocator, &screen, "[Override]"));
    try dialog.handleKey(.enter, .host_user_key, null);
    try expectEqual(Layer.editor, dialog.layer);
    try expect(!dialog.model.needs_initialization);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "[tpl: go.yaml]"));
    // Nothing written until Ctrl+S.
    try expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "sbxenv.yaml", .{}));
    try dialog.handleKey(.ctrl_s, .host_user_key, null);
    if (tmp.dir.access(std.testing.io, "sbxenv.yaml", .{})) |_| {} else |_| return error.TestUnexpectedResult;
}

test "FLD-EDT-001.I4 E1 invalid field highlights sanitized inline error and blocks save" {
    // @test(FLD-EDT-001.I4#720e816e)
    // @test(FLD-EDT-001.E1#db227b9e)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{ .io = std.testing.io, .local_path = local });
    defer dialog.deinit();
    // Open name field and try invalid name with hostile escape.
    dialog.model.selected_row = 0;
    try dialog.handleKey(.enter, .host_user_key, null);
    try expectEqual(Layer.input_form, dialog.layer);
    for ("-bad\x1b[31m") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, null);
    try dialog.handleKey(.enter, .host_user_key, null);
    try expectEqual(Layer.input_form, dialog.layer);
    try expect(dialog.model.inlineError() != null);
    try expect(std.mem.indexOfScalar(u8, dialog.model.inlineError().?, 0x1b) == null);
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 110, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "invalid sandbox name"));
    try expect(!try screenContains(allocator, &screen, "\x1b"));
    // Save blocked while invalid input form is open.
    try dialog.handleKey(.ctrl_s, .host_user_key, null);
    try expectEqual(Layer.input_form, dialog.layer);
    const after = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(4096));
    defer allocator.free(after);
    try expectEqualStrings("schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n", after);
}

test "FLD-EDT-001.I7 unsaved changes guard prompts save discard stay and writes zero on discard" {
    // @test(FLD-EDT-001.I7#d471c32a)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const original = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{ .io = std.testing.io, .local_path = local });
    defer dialog.deinit();
    try dialog.model.setOptionValue("cpus", "4");
    try dialog.handleKey(.escape, .host_user_key, null);
    try expectEqual(Layer.unsaved_guard, dialog.layer);
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "Unsaved Changes"));
    try expect(try screenContains(allocator, &screen, "[s] Save & Close"));
    try expect(try screenContains(allocator, &screen, "[d] Discard changes"));
    try expect(try screenContains(allocator, &screen, "[Esc] Stay in editor"));
    // Esc stays in editor.
    try dialog.handleKey(.escape, .host_user_key, null);
    try expectEqual(Layer.editor, dialog.layer);
    try dialog.handleKey(.escape, .host_user_key, null);
    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, null);
    try expect(dialog.close_requested);
    const after_discard = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(4096));
    defer allocator.free(after_discard);
    try expectEqualStrings(original, after_discard);
}

test "FLD-EDT-001.I8 I7 sample saves and policy-only save leaves sbxenv untouched and offers live sync" {
    // @test(FLD-EDT-001.I8#a099d713)
    // @test(FLD-EDT-001.S4#715b28c2)
    // @test(FLD-EDT-001.I7#d471c32a)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const original = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });

    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = "[]", .policy_ls_json = "{\"rules\":[]}" });
    var provider = SessionEditorDialog.init(.{ .io = std.testing.io, .local_path = local });
    defer provider.deinit();
    const p = provider.provider();
    var port = TestPortForEditor{};
    var router = try tui.router.Router.init(allocator, .{
        .terminal = port.port(),
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{ .agent = "claude", .sandbox = "demo" });
    defer osc.deinit();
    var bar = tui.status_bar.StatusBarState{ .sandbox_name = "demo", .agent_name = "claude" };
    var dummy_worker: sandbox.events.EventWorker = undefined;
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = fake.asBackend(),
        .worker = &dummy_worker,
        .sandbox_name = "demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
        .local_sbxenv_path = local,
    };
    try router.openDialogForHost(.editor);
    p.vtable.open.?(p.ctx, &host, .editor);
    try expect(provider.dialog != null);
    const dialog = &provider.dialog.?;
    // Add only allow policy via model then Ctrl+S.
    try dialog.model.addPolicy(.allow, "api.openai.com");
    p.vtable.key.?(p.ctx, &host, .editor, vaxis.Key{ .codepoint = 's', .mods = .{ .ctrl = true } });
    try expectEqual(Layer.policy_confirm, dialog.layer);
    const after_local = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(4096));
    defer allocator.free(after_local);
    try expectEqualStrings(original, after_local);
    const side = try tmp.dir.readFileAlloc(std.testing.io, ".perithek.yaml", allocator, .limited(4096));
    defer allocator.free(side);
    try expect(std.mem.indexOf(u8, side, "api.openai.com") != null);
    // Render prompt modal.
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 26, .cols = 110, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "Apply Policies Live?"));
    try expect(try screenContains(allocator, &screen, "[ALLOW] api.openai.com"));
    // Confirm y applies via backend without recreation.
    p.vtable.key.?(p.ctx, &host, .editor, vaxis.Key{ .codepoint = 'y' });
    try expectEqual(Layer.editor, dialog.layer);
    try expectEqual(@as(usize, 1), fake.allow_calls);
    try expectEqual(@as(usize, 0), fake.environment_removals);
}

test "FLD-EDT-001.I8 S3 in-session creation change opens recreation confirmation and runs six steps" {
    // @test(FLD-EDT-001.I8#a099d713)
    // @test(FLD-EDT-001.S3#355a36c3)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = "[]", .policy_ls_json = "{\"rules\":[]}", .ls_json = "[]", .events_json = "" });
    const worker = try sandbox.events.EventWorker.start(allocator, fake.asBackend(), .{
        .sandbox_name = "demo",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
    });
    defer {
        worker.stopAndJoin();
        worker.deinit();
    }
    var spawner = EditorTestSpawner{};
    var mgr = terminal.manager.Manager.init(allocator, .{
        .context = .{
            .env_paths = &.{local},
            .agent = "claude",
            .workdir_basename = "demo",
            .vm_shell = "bash",
        },
        .spawner = .{ .ctx = &spawner, .spawnFn = EditorTestSpawner.spawn },
        .stderr_fd = null,
    });
    defer mgr.deinit();
    var provider = SessionEditorDialog.init(.{ .io = std.testing.io, .local_path = local });
    defer provider.deinit();
    const p = provider.provider();
    var port = TestPortForEditor{};
    var router = try tui.router.Router.init(allocator, .{
        .terminal = port.port(),
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{ .agent = "claude", .sandbox = "demo" });
    defer osc.deinit();
    var bar = tui.status_bar.StatusBarState{ .sandbox_name = "demo", .agent_name = "claude" };
    const env_paths = [_][]const u8{local};
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = fake.asBackend(),
        .worker = worker,
        .sandbox_name = "demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
        .manager = &mgr,
        .env_paths = &env_paths,
        .sbxenv_name = "demo",
        .local_sbxenv_path = local,
    };
    try router.openDialogForHost(.editor);
    p.vtable.open.?(p.ctx, &host, .editor);
    const dialog = &provider.dialog.?;
    try dialog.model.addEnvVar("FOO", "bar");
    p.vtable.key.?(p.ctx, &host, .editor, vaxis.Key{ .codepoint = 's', .mods = .{ .ctrl = true } });
    try expectEqual(Layer.recreation_confirm, dialog.layer);
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 26, .cols = 110, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "Confirm Sandbox Recreation"));
    try expect(try screenContains(allocator, &screen, "Lost:"));
    try expect(try screenContains(allocator, &screen, "Preserved:"));
    var saw_danger_border = false;
    for (0..screen.height) |r| {
        for (0..screen.width) |c| {
            const cell = screen.readCell(@intCast(c), @intCast(r)).?;
            if (std.mem.eql(u8, cell.char.grapheme, "\u{256D}") and cell.style.fg.eql(tui.tokens.activeTheme().border_danger.toVaxis())) saw_danger_border = true;
        }
    }
    try expect(saw_danger_border);
    // Confirm y -> recreation starts but does NOT write sbxenv.yaml before step 4.
    p.vtable.key.?(p.ctx, &host, .editor, vaxis.Key{ .codepoint = 'y' });
    try expectEqual(Layer.recreating, dialog.layer);
    const before_step4 = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(4096));
    defer allocator.free(before_step4);
    try expect(std.mem.indexOf(u8, before_step4, "FOO: bar") == null);
    const tick = p.vtable.tick.?;
    for (0..7) |_| {
        tick(p.ctx, &host);
        if (dialog.layer != .recreating) break;
    }
    const saved = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(4096));
    defer allocator.free(saved);
    try expect(std.mem.indexOf(u8, saved, "FOO: bar") != null);
    try expectEqual(@as(usize, 1), fake.environment_removals);
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());
}

test "FLD-EDT-001.I8 FLD-EDT-002 save-only recreation prompt writes both files without recreating and applies next launch" {
    // @test(FLD-EDT-001.I8#a099d713)
    // @test(FLD-EDT-002.I1#381bf1c8)
    // @test(FLD-EDT-002.I2#79fc9e62)
    // @test(FLD-EDT-002.I3#1b5d261b)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const original = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .approvals_json = "[]",
        .policy_ls_json = "{\"rules\":[]}",
    });

    var dialog = try EditorDialog.init(allocator, std.testing.io, .{
        .io = std.testing.io,
        .local_path = local,
        .session_mode = true,
        .sandbox_name = "demo",
        .backend = fake.asBackend(),
    });
    defer dialog.deinit();
    try dialog.model.addPolicy(.allow, "api.openai.com");
    try dialog.model.addEnvVar("FOO", "bar");
    try dialog.handleKey(.ctrl_s, .host_user_key, null);
    try expectEqual(Layer.recreation_confirm, dialog.layer);

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 26, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "[s] Save only (next launch)"));

    try dialog.handleKey(.{ .char = 's' }, .host_user_key, null);
    try expectEqual(Layer.editor, dialog.layer);
    try expect(!dialog.model.isDirty());
    try expect(!dialog.close_requested);
    const saved = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(4096));
    defer allocator.free(saved);
    try expect(std.mem.indexOf(u8, saved, "FOO: bar") != null);
    const side = try tmp.dir.readFileAlloc(std.testing.io, ".perithek.yaml", allocator, .limited(4096));
    defer allocator.free(side);
    try expect(std.mem.indexOf(u8, side, "api.openai.com") != null);
    try expect(dialog.model.notice() != null);
    try expect(std.mem.indexOf(u8, dialog.model.notice().?, "next launch") != null);
    for (dialog.model.notice().?) |ch| try expect(ch >= 0x20 or ch == '\n');
    try expectEqual(@as(usize, 0), fake.allow_calls);
    try expectEqual(@as(usize, 0), fake.deny_calls);
    try expectEqual(@as(usize, 0), fake.environment_removals);
    try expectEqual(@as(usize, 0), fake.environment_runs);

    // Save-only during Save & Close closes the editor without recreation.
    try dialog.model.addEnvVar("BAZ", "qux");
    dialog.close_after_save = true;
    try dialog.handleKey(.ctrl_s, .host_user_key, null);
    try expectEqual(Layer.recreation_confirm, dialog.layer);
    try dialog.handleKey(.{ .char = 'S' }, .host_user_key, null);
    try expectEqual(Layer.editor, dialog.layer);
    try expect(dialog.close_requested);
    try expect(!dialog.close_after_save);
    try expectEqual(@as(usize, 0), fake.environment_removals);
    try expectEqual(@as(usize, 0), fake.allow_calls);
}

test "FLD-EDT-001.I8 FLD-REC-001.E2 step-3 failure leaves sbxenv.yaml untouched and retry saves at step 4" {
    // @test(FLD-EDT-001.I8#a099d713)
    // @test(FLD-REC-001.E2#67917890)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const original = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .approvals_json = "[]",
        .policy_ls_json = "{\"rules\":[]}",
        .ls_json = "[]",
        .events_json = "",
    });
    fake.remove_environment_failures_remaining = 1;
    const worker = try sandbox.events.EventWorker.start(allocator, fake.asBackend(), .{
        .sandbox_name = "demo",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
    });
    defer {
        worker.stopAndJoin();
        worker.deinit();
    }
    var spawner = EditorTestSpawner{};
    var mgr = terminal.manager.Manager.init(allocator, .{
        .context = .{
            .env_paths = &.{local},
            .agent = "claude",
            .workdir_basename = "demo",
            .vm_shell = "bash",
        },
        .spawner = .{ .ctx = &spawner, .spawnFn = EditorTestSpawner.spawn },
        .stderr_fd = null,
    });
    defer mgr.deinit();
    var provider = SessionEditorDialog.init(.{ .io = std.testing.io, .local_path = local });
    defer provider.deinit();
    const p = provider.provider();
    var port = TestPortForEditor{};
    var router = try tui.router.Router.init(allocator, .{
        .terminal = port.port(),
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{ .agent = "claude", .sandbox = "demo" });
    defer osc.deinit();
    var bar = tui.status_bar.StatusBarState{ .sandbox_name = "demo", .agent_name = "claude" };
    const env_paths = [_][]const u8{local};
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = fake.asBackend(),
        .worker = worker,
        .sandbox_name = "demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
        .manager = &mgr,
        .env_paths = &env_paths,
        .sbxenv_name = "demo",
        .local_sbxenv_path = local,
    };
    try router.openDialogForHost(.editor);
    p.vtable.open.?(p.ctx, &host, .editor);
    const dialog = &provider.dialog.?;
    try dialog.model.addEnvVar("FOO", "bar");
    p.vtable.key.?(p.ctx, &host, .editor, vaxis.Key{ .codepoint = 's', .mods = .{ .ctrl = true } });
    try expectEqual(Layer.recreation_confirm, dialog.layer);
    p.vtable.key.?(p.ctx, &host, .editor, vaxis.Key{ .codepoint = 'y' });
    const tick = p.vtable.tick.?;
    for (0..5) |_| {
        tick(p.ctx, &host);
        if (dialog.layer != .recreating) break;
    }
    try expectEqual(Layer.recovery_error, dialog.layer);
    const untouched = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(4096));
    defer allocator.free(untouched);
    try expectEqualStrings(original, untouched);
    try expectError(error.FileNotFound, tmp.dir.access(std.testing.io, ".perithek.yaml", .{}));
    // Retry resumes from failed step 3 and commits local files at step 4.
    try dialog.beginRetry(&host);
    try expectEqual(@as(?recreate.Step, .step_3_remove_environment), dialog.recreate_state.nextStep());
    for (0..7) |_| {
        tick(p.ctx, &host);
        if (dialog.layer != .recreating) break;
    }
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());
    const recovered = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(4096));
    defer allocator.free(recovered);
    try expect(std.mem.indexOf(u8, recovered, "FOO: bar") != null);
}

test "FLD-POL-001.I6 post-recreation sync applies declared allow/deny policies" {
    // @test(FLD-POL-001.I6#55163b78)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".perithek.yaml",
        .data = "schemaVersion: \"1\"\npolicies:\n  allow:\n    - api.example.com\n  deny:\n    - blocked.example.com\n",
    });
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .approvals_json = "[]",
        .policy_ls_json = "{\"rules\":[]}",
        .ls_json = "[]",
        .events_json = "",
    });
    const worker = try sandbox.events.EventWorker.start(allocator, fake.asBackend(), .{
        .sandbox_name = "demo",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
    });
    defer {
        worker.stopAndJoin();
        worker.deinit();
    }
    var spawner = EditorTestSpawner{};
    var mgr = terminal.manager.Manager.init(allocator, .{
        .context = .{
            .env_paths = &.{local},
            .agent = "claude",
            .workdir_basename = "demo",
            .vm_shell = "bash",
        },
        .spawner = .{ .ctx = &spawner, .spawnFn = EditorTestSpawner.spawn },
        .stderr_fd = null,
    });
    defer mgr.deinit();
    var provider = SessionEditorDialog.init(.{ .io = std.testing.io, .local_path = local });
    defer provider.deinit();
    const p = provider.provider();
    var port = TestPortForEditor{};
    var router = try tui.router.Router.init(allocator, .{
        .terminal = port.port(),
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{ .agent = "claude", .sandbox = "demo" });
    defer osc.deinit();
    var bar = tui.status_bar.StatusBarState{ .sandbox_name = "demo", .agent_name = "claude" };
    const env_paths = [_][]const u8{local};
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = fake.asBackend(),
        .worker = worker,
        .sandbox_name = "demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
        .manager = &mgr,
        .env_paths = &env_paths,
        .sbxenv_name = "demo",
        .local_sbxenv_path = local,
    };
    try router.openDialogForHost(.editor);
    p.vtable.open.?(p.ctx, &host, .editor);
    const dialog = &provider.dialog.?;
    try dialog.model.addEnvVar("FOO", "bar");
    p.vtable.key.?(p.ctx, &host, .editor, vaxis.Key{ .codepoint = 's', .mods = .{ .ctrl = true } });
    p.vtable.key.?(p.ctx, &host, .editor, vaxis.Key{ .codepoint = 'y' });
    const tick = p.vtable.tick.?;
    for (0..7) |_| {
        tick(p.ctx, &host);
        if (dialog.layer != .recreating) break;
    }
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());
    try expectEqual(@as(usize, 1), fake.allow_calls);
    try expectEqual(@as(usize, 1), fake.deny_calls);
    try expectEqualStrings("blocked.example.com", fake.lastHost());
}

test "FLD-EDT-001.I7 router-level dirty Esc opens unsaved guard and reopen reloads from disk" {
    // @test(FLD-EDT-001.I7#d471c32a)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    var provider = SessionEditorDialog.init(.{ .io = std.testing.io, .local_path = local });
    defer provider.deinit();
    const p = provider.provider();
    var port = TestPortForEditor{};
    var router = try tui.router.Router.init(allocator, .{
        .terminal = port.port(),
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{ .agent = "claude", .sandbox = "demo" });
    defer osc.deinit();
    var bar = tui.status_bar.StatusBarState{ .sandbox_name = "demo", .agent_name = "claude" };
    var dummy_worker: sandbox.events.EventWorker = undefined;
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = undefined,
        .worker = &dummy_worker,
        .sandbox_name = "demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
        .local_sbxenv_path = local,
    };
    var overlay = tui.session.OverlayState{
        .worker = &dummy_worker,
        .osc2_ctl = &osc,
        .provider = &p,
        .dialog_host = &host,
    };
    router.overlay = overlay.sink();
    try router.openDialogForHost(.editor);
    p.vtable.open.?(p.ctx, &host, .editor);
    const dialog = &provider.dialog.?;
    try dialog.model.setOptionValue("cpus", "4");
    // Report nested while dirty so router Esc cancels into unsaved_guard instead of closing.
    _ = try router.handleKey(vaxis.Key{ .codepoint = vaxis.Key.escape, .mods = .{} });
    try expectEqual(Layer.unsaved_guard, dialog.layer);
    try expectEqual(tui.focus.Focus.dialog, router.currentFocus());
    // Esc inside guard returns to editor (still dirty/nested).
    _ = try router.handleKey(vaxis.Key{ .codepoint = vaxis.Key.escape, .mods = .{} });
    try expectEqual(Layer.editor, dialog.layer);
    try expectEqual(tui.focus.Focus.dialog, router.currentFocus());
    // Discard stale edits from menu reopen; external disk changes are reloaded.
    router.closeDialog() catch {};
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\nsandboxOptions:\n  cpus: 2\n" });
    try router.openDialogForHost(.editor);
    try expect(provider.dialog != null);
    try expectEqualStrings("2", provider.dialog.?.model.optionValue("cpus").?);
    try expect(!provider.dialog.?.model.isDirty());
}

test "FLD-EDT-001.I3 I5 [k] Skills overlay opens on top of editor and returns on Esc" {
    // @test(FLD-EDT-001.I3#899e9392)
    // @test(FLD-EDT-001.I5#66dcc409)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .skills_ls_json = "{\"store\":\"/home/user/.local/state/agent-skills\",\"skills\":[\"frontend-design\",\"pdf\"]}",
    });
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{ .io = std.testing.io, .local_path = local, .backend = fake.asBackend(), .sandbox_name = "demo" });
    defer dialog.deinit();
    dialog.model.selectSection(.options);
    dialog.model.selected_row = 3;
    try dialog.handleKey(.{ .char = 'k' }, .host_user_key, null);
    try expectEqual(Layer.skills_overlay, dialog.layer);
    try expectEqual(@as(usize, 3), dialog.model.selected_row);
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 28, .cols = 110, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "Skills Store"));
    try expect(try screenContains(allocator, &screen, "frontend-design"));
    try dialog.handleKey(.escape, .host_user_key, null);
    try expectEqual(Layer.editor, dialog.layer);
    try expectEqual(@as(usize, 1), fake.skills_list_calls);
}

test "FLD-EDT-001.I3 Space in Network toggles local ALLOW/DENY and inherited policies are read-only" {
    // @test(FLD-EDT-001.I3#899e9392)
    // @test(FLD-EDT-001.I6#9d74e9d5)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/go.yaml",
        .data = "schemaVersion: 1\nagent: claude\nworkspace: .\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/go.perithek.yaml",
        .data = "schemaVersion: \"1\"\npolicies:\n  allow:\n    - inherited.example.com\n  deny:\n    - blocked.example.com\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".perithek.yaml",
        .data = "schemaVersion: \"1\"\ntemplate: go.yaml\npolicies:\n  allow:\n    - local.example.com\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n",
    });
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const tdir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(tdir);
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{ .io = std.testing.io, .local_path = local, .templates_dir = tdir, .sandbox_name = "demo" });
    defer dialog.deinit();
    dialog.model.selectSection(.network);
    try expectEqual(@as(usize, 2), dialog.model.inheritedPolicyCount());
    try expectEqual(@as(usize, 4), dialog.model.rowCount()); // 1 profile + 1 local + 2 inherited
    dialog.model.selected_row = 1;
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, null);
    try expectEqual(@as(usize, 0), dialog.model.policies().allow.len);
    try expectEqual(@as(usize, 1), dialog.model.policies().deny.len);
    try expectEqualStrings("local.example.com", dialog.model.policies().deny[0]);
    // Toggle back DENY -> ALLOW with Space.
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, null);
    try expectEqual(@as(usize, 1), dialog.model.policies().allow.len);
    try expectEqual(@as(usize, 0), dialog.model.policies().deny.len);
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 28, .cols = 110, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    dialog.model.selected_row = 0;
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "inherited.example.com"));
    try expect(try screenContains(allocator, &screen, "(tpl: go.yaml)"));
    // Attempting to mutate/remove an inherited row is refused inline.
    dialog.model.selected_row = 2; // first inherited policy row
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, null);
    try expect(dialog.model.inlineError() != null);
    try expect(std.mem.indexOf(u8, dialog.model.inlineError().?, "read-only") != null);
    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, null);
    try expectEqual(@as(usize, 1), dialog.model.policies().allow.len);
}

test "FLD-EDT-001.I3 I4 port form exposes protocol tcp/udp and rejects invalid protocol" {
    // @test(FLD-EDT-001.I3#899e9392)
    // @test(FLD-EDT-001.I4#720e816e)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{ .io = std.testing.io, .local_path = local });
    defer dialog.deinit();
    dialog.model.selectSection(.runtime);
    dialog.model.selectRuntimeTab(.ports);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, null);
    try expectEqual(Layer.input_form, dialog.layer);
    try expectEqual(@as(usize, 4), dialog.form.fieldCount());
    for ("8080") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, null);
    try dialog.handleKey(.tab, .host_user_key, null);
    try dialog.handleKey(.tab, .host_user_key, null);
    try dialog.handleKey(.tab, .host_user_key, null);
    for ("udp") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, null);
    try dialog.handleKey(.enter, .host_user_key, null);
    try expectEqual(Layer.editor, dialog.layer);
    const ports = try dialog.model.ports(allocator);
    defer {
        for (ports) |*p| p.deinit(allocator);
        if (ports.len > 0) allocator.free(ports);
    }
    try expectEqual(@as(usize, 1), ports.len);
    try expectEqualStrings("udp", ports[0].protocol.?);
    // Reject invalid protocol inline and keep existing port list intact.
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, null);
    for ("9090") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, null);
    try dialog.handleKey(.tab, .host_user_key, null);
    try dialog.handleKey(.tab, .host_user_key, null);
    try dialog.handleKey(.tab, .host_user_key, null);
    for ("icmp") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, null);
    try dialog.handleKey(.enter, .host_user_key, null);
    try expectEqual(Layer.input_form, dialog.layer);
    try expect(dialog.model.inlineError() != null);
}

test "FLD-EDT-001.E2 session editor displays sanitized load error banner for malformed files" {
    // @test(FLD-EDT-001.E2#3b6a7874)
    // @test(FLD-EDT-001.I9#cf3ad5cb)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const malformed = "schemaVersion: 1\nname: [unclosed\n";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = malformed });
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    var provider = SessionEditorDialog.init(.{ .io = std.testing.io, .local_path = local });
    defer provider.deinit();
    const p = provider.provider();
    var port = TestPortForEditor{};
    var router = try tui.router.Router.init(allocator, .{
        .terminal = port.port(),
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{ .agent = "claude", .sandbox = "demo" });
    defer osc.deinit();
    var bar = tui.status_bar.StatusBarState{ .sandbox_name = "demo", .agent_name = "claude" };
    var dummy_worker: sandbox.events.EventWorker = undefined;
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = undefined,
        .worker = &dummy_worker,
        .sandbox_name = "demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
        .local_sbxenv_path = local,
    };
    p.vtable.open.?(p.ctx, &host, .editor);
    try expect(provider.dialog == null);
    try expectEqual(tui.focus.DialogLayer.root, p.vtable.layer.?(p.ctx, .editor));
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try expect(p.vtable.draw.?(p.ctx, &host, rootWindow(&screen), .editor));
    try expect(try screenContains(allocator, &screen, "Editor Load Error"));
    try expect(try screenContains(allocator, &screen, "malformed YAML"));
    try expect(!try screenContains(allocator, &screen, "\x1b"));
    const after = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(4096));
    defer allocator.free(after);
    try expectEqualStrings(malformed, after);
}

test "FLD-EDT-001.E2 malformed template selection stays in template_init with inline error" {
    // @test(FLD-EDT-001.E2#3b6a7874)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/bad.yaml", .data = "schemaVersion: 1\nname: [unclosed\n" });
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const tdir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(tdir);
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{ .io = std.testing.io, .local_path = local, .templates_dir = tdir });
    defer dialog.deinit();
    try expectEqual(Layer.template_init, dialog.layer);
    const cand = dialog.selectedTemplate().?;
    try expectError(error.MalformedYaml, dialog.applyTemplateCandidate(cand, .copy));
    try expectEqual(Layer.template_init, dialog.layer);
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "malformed YAML"));
    try expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "sbxenv.yaml", .{}));
}

test "FLD-EDT-001.I8 I7 template link change in session opens recreation confirmation" {
    // @test(FLD-EDT-001.I8#a099d713)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/go.yaml", .data = "schemaVersion: 1\nagent: claude\nworkspace: .\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const tdir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(tdir);
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{ .io = std.testing.io, .local_path = local, .templates_dir = tdir, .session_mode = true });
    defer dialog.deinit();
    try dialog.model.linkTemplate("go.yaml");
    try dialog.handleKey(.ctrl_s, .host_user_key, null);
    try expectEqual(Layer.recreation_confirm, dialog.layer);
}

test "FLD-EDT-001.I9 rejects non-host origin before any editor mutation" {
    // @test(FLD-EDT-001.I9#cf3ad5cb)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{ .io = std.testing.io, .local_path = local });
    defer dialog.deinit();
    for ([_]security.authz.Origin{ .daemon_event, .agent_pty_output, .automatic_timer }) |origin| {
        try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.{ .char = 'a' }, origin, null));
        try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.escape, origin, null));
        try expectError(error.ExplicitHostUserActionRequired, dialog.handlePaste("x", origin));
    }
    try expectEqual(Layer.editor, dialog.layer);
    try expect(!dialog.model.isDirty());
}

test "FLD-EDT-001 OOM: dialog render and key transitions are allocation-failure safe" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const Runner = struct {
        fn run(a: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, path: []const u8) !void {
            try dir.writeFile(io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
            dir.deleteFile(io, ".perithek.yaml") catch {};
            var dialog = try EditorDialog.init(a, io, .{ .io = io, .local_path = path });
            defer dialog.deinit();
            try dialog.model.addPolicy(.allow, "proxy.golang.org");
            var screen = try vaxis.Screen.init(a, .{ .rows = 24, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
            defer screen.deinit(a);
            var renderer = EditorDialogRenderer.init(a);
            defer renderer.deinit();
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
            try dialog.handleKey(.escape, .host_user_key, null);
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
            try dialog.handleKey(.escape, .host_user_key, null);
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Runner.run, .{ std.testing.io, tmp.dir, local });
}

const EditorTestSpawner = struct {
    fn spawn(_: ?*anyopaque, allocator: std.mem.Allocator, request: terminal.manager.SpawnRequest) terminal.manager.Error!*terminal.pty.PtyHandle {
        return terminal.pty.PtyHandle.initFakeWithSize(allocator, null, request.rows, request.cols);
    }
};

const TestPortForEditor = struct {
    fn writeInput(_: ?*anyopaque, _: []const u8) tui.router.PortError!void {}
    fn writePaste(_: ?*anyopaque, _: []const u8) tui.router.PortError!void {}
    fn mouse(_: ?*anyopaque, _: tui.router.PtyMouseEvent) tui.router.PortError!tui.router.MouseResult {
        return .ignored;
    }
    fn scrollShortcut(_: ?*anyopaque, _: tui.router.ScrollKey, _: bool) bool {
        return false;
    }
    fn toggleGuest(_: ?*anyopaque) tui.router.PortError!void {}
    fn syncFocus(_: ?*anyopaque, _: tui.router.FocusStateView) tui.router.PortError!void {}
    fn pollLifecycle(_: ?*anyopaque) tui.router.PortError!tui.router.LifecycleResult {
        return .{ .kind = .none };
    }
    fn hasVm(_: ?*anyopaque) bool {
        return false;
    }
    fn hasAgent(_: ?*anyopaque) bool {
        return true;
    }

    fn port(self: *TestPortForEditor) tui.router.TerminalPort {
        return .{ .ctx = self, .vtable = &vtable };
    }

    const vtable = tui.router.TerminalPort.VTable{
        .writeInput = writeInput,
        .writePaste = writePaste,
        .mouse = mouse,
        .scrollShortcut = scrollShortcut,
        .toggleGuest = toggleGuest,
        .syncFocus = syncFocus,
        .pollLifecycle = pollLifecycle,
        .hasVm = hasVm,
        .hasAgent = hasAgent,
    };
};

test "TRM-CLI-004.S2 FLD-EDT-001.S1 template init then Ctrl+R saves fresh project and requests run" {
    // @test(TRM-CLI-004.S2#6a861c8a)
    // @test(FLD-EDT-001.S1#bc3c541a)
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
    const tdir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(tdir);
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{
        .io = std.testing.io,
        .local_path = local,
        .templates_dir = tdir,
        .agents = &.{"claude"},
        .workdir_basename = "fresh-app",
    });
    defer dialog.deinit();
    try expectEqual(Layer.template_init, dialog.layer);
    dialog.template_mode = .copy;
    try dialog.handleKey(.enter, .host_user_key, null);
    try expectEqual(Layer.editor, dialog.layer);
    try dialog.model.setNameValue("fresh-api");
    try dialog.model.setOptionValue("skills", "readonly");
    try dialog.handleKey(.ctrl_r, .host_user_key, null);
    try expect(dialog.run_requested);
    try expect(dialog.close_requested);
    const saved_local = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(100000));
    defer allocator.free(saved_local);
    try expect(std.mem.indexOf(u8, saved_local, "name: fresh-api") != null);
    try expect(std.mem.indexOf(u8, saved_local, "writableEnvFiles: false") != null);
    try expect(std.mem.indexOf(u8, saved_local, "skills: readonly") != null);
    try expect(std.mem.indexOf(u8, saved_local, "kits:") != null);
    try expect(std.mem.indexOf(u8, saved_local, "# perithek-template") == null);
}

test "TRM-CLI-004.E3 malformed target preload exits non-zero before alternate screen and leaves file intact" {
    // @test(TRM-CLI-004.E3#cd892ce0)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const bad = try testAbsPath(&tmp, allocator, "bad.yaml");
    defer allocator.free(bad);
    const malformed = "schemaVersion: 1\nname: [unclosed\n";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "bad.yaml", .data = malformed });
    const result = runStandaloneEditor(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = -1, .stdout_fd = -1, .stderr_fd = -1 },
        .local_path = bad,
    });
    try expectEqual(StandaloneResult.exit_nonzero, result);
    const after = try tmp.dir.readFileAlloc(std.testing.io, "bad.yaml", allocator, .limited(4096));
    defer allocator.free(after);
    try expectEqualStrings(malformed, after);
}

test "FLD-EDT-001.I3 TUI-NAV-001.I8 editor Tab/Shift+Tab sections, runtime arrows/h/l, and footer hint" {
    // @test(FLD-EDT-001.I3#899e9392)
    // @test(TUI-NAV-001.I8#020bb9bb)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{ .io = std.testing.io, .local_path = local });
    defer dialog.deinit();

    try expectEqual(editor_model.Section.identity, dialog.model.section);
    try dialog.handleKey(.tab, .host_user_key, null);
    try expectEqual(editor_model.Section.options, dialog.model.section);
    try dialog.handleKey(.tab, .host_user_key, null);
    try expectEqual(editor_model.Section.network, dialog.model.section);
    try dialog.handleKey(.tab, .host_user_key, null);
    try expectEqual(editor_model.Section.runtime, dialog.model.section);
    try dialog.handleKey(.tab, .host_user_key, null);
    try expectEqual(editor_model.Section.identity, dialog.model.section);

    // Reverse cycle 1 -> 4 -> 3 -> 2 -> 1.
    try dialog.handleKey(.backtab, .host_user_key, null);
    try expectEqual(editor_model.Section.runtime, dialog.model.section);
    try dialog.handleKey(.backtab, .host_user_key, null);
    try expectEqual(editor_model.Section.network, dialog.model.section);
    try dialog.handleKey(.backtab, .host_user_key, null);
    try expectEqual(editor_model.Section.options, dialog.model.section);
    try dialog.handleKey(.backtab, .host_user_key, null);
    try expectEqual(editor_model.Section.identity, dialog.model.section);

    // Runtime sub-tabs cycle with Left/Right, h/l, and [ / ].
    try dialog.handleKey(.{ .char = '4' }, .host_user_key, null);
    try expectEqual(editor_model.Section.runtime, dialog.model.section);
    try expectEqual(editor_model.RuntimeTab.env, dialog.model.runtime_tab);
    try dialog.handleKey(.right, .host_user_key, null);
    try expectEqual(editor_model.RuntimeTab.ports, dialog.model.runtime_tab);
    try dialog.handleKey(.{ .char = 'l' }, .host_user_key, null);
    try expectEqual(editor_model.RuntimeTab.kits, dialog.model.runtime_tab);
    try dialog.handleKey(.{ .char = ']' }, .host_user_key, null);
    try expectEqual(editor_model.RuntimeTab.secrets, dialog.model.runtime_tab);
    try dialog.handleKey(.{ .char = '[' }, .host_user_key, null);
    try expectEqual(editor_model.RuntimeTab.kits, dialog.model.runtime_tab);
    try dialog.handleKey(.left, .host_user_key, null);
    try expectEqual(editor_model.RuntimeTab.ports, dialog.model.runtime_tab);
    try dialog.handleKey(.{ .char = 'h' }, .host_user_key, null);
    try expectEqual(editor_model.RuntimeTab.env, dialog.model.runtime_tab);
    try dialog.handleKey(.left, .host_user_key, null);
    try expectEqual(editor_model.RuntimeTab.mcp, dialog.model.runtime_tab);
    try dialog.handleKey(.right, .host_user_key, null);
    try expectEqual(editor_model.RuntimeTab.env, dialog.model.runtime_tab);

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 28, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "\u{2190}/\u{2192} or h/l sub-tab"));
    try expect(try screenContains(allocator, &screen, "[Env]"));
}

test "FLD-EDT-001.I3 TUI-NAV-001.I8 Left/Right reverse-cycle skills and pullPolicy selectors" {
    // @test(FLD-EDT-001.I3#899e9392)
    // @test(TUI-NAV-001.I8#020bb9bb)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{ .io = std.testing.io, .local_path = local });
    defer dialog.deinit();
    dialog.model.selectSection(.options);
    dialog.model.selected_row = 2;

    try expectEqualStrings("off", dialog.model.optionValue("skills") orelse "off");
    try dialog.handleKey(.left, .host_user_key, null);
    try expectEqualStrings("readwrite", dialog.model.optionValue("skills").?);
    try dialog.handleKey(.left, .host_user_key, null);
    try expectEqualStrings("readonly", dialog.model.optionValue("skills").?);
    try dialog.handleKey(.left, .host_user_key, null);
    try expectEqualStrings("off", dialog.model.optionValue("skills").?);
    try dialog.handleKey(.right, .host_user_key, null);
    try expectEqualStrings("readonly", dialog.model.optionValue("skills").?);
    try dialog.handleKey(.right, .host_user_key, null);
    try expectEqualStrings("readwrite", dialog.model.optionValue("skills").?);
    try dialog.handleKey(.right, .host_user_key, null);
    try expectEqualStrings("off", dialog.model.optionValue("skills").?);

    dialog.model.selected_row = 5;
    try expectEqualStrings("default", dialog.model.optionValue("pullPolicy") orelse "default");
    try dialog.handleKey(.left, .host_user_key, null);
    try expectEqualStrings("never", dialog.model.optionValue("pullPolicy").?);
    try dialog.handleKey(.left, .host_user_key, null);
    try expectEqualStrings("missing", dialog.model.optionValue("pullPolicy").?);
    try dialog.handleKey(.left, .host_user_key, null);
    try expectEqualStrings("always", dialog.model.optionValue("pullPolicy").?);
    try dialog.handleKey(.left, .host_user_key, null);
    try expectEqualStrings("default", dialog.model.optionValue("pullPolicy").?);
    try dialog.handleKey(.right, .host_user_key, null);
    try expectEqualStrings("always", dialog.model.optionValue("pullPolicy").?);
}

test "FLD-EDT-001.I3 TUI-NAV-001.I8 editor sub-forms retreat and raw/vaxis Shift+Tab mappings" {
    // @test(FLD-EDT-001.I3#899e9392)
    // @test(TUI-NAV-001.I8#020bb9bb)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{ .io = std.testing.io, .local_path = local });
    defer dialog.deinit();

    try expectEqual(Key.backtab, mapVaxisKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }).?);
    try expectEqual(Key.tab, mapVaxisKey(.{ .codepoint = vaxis.Key.tab }).?);
    var raw = RawParsedKey{};
    var raw_keys: std.ArrayList(Key) = .empty;
    defer raw_keys.deinit(allocator);
    try raw.feed(allocator, "\x1b[Z", &raw_keys);
    try expectEqual(@as(usize, 1), raw_keys.items.len);
    try expectEqual(Key.backtab, raw_keys.items[0]);

    const kinds = [_]FormKind{ .env, .port, .kit, .secret_command, .secret_ref, .mcp, .mount };
    for (kinds) |kind| {
        dialog.openForm(kind);
        const count = dialog.form.fieldCount();
        try expect(count >= 1);
        try expectEqual(@as(usize, 0), dialog.form.field);
        try dialog.handleKey(.backtab, .host_user_key, null);
        try expectEqual(if (count == 1) @as(usize, 0) else count - 1, dialog.form.field);
        try dialog.handleKey(.backtab, .host_user_key, null);
        try expectEqual(if (count <= 2) @as(usize, 0) else count - 2, dialog.form.field);
        try dialog.handleKey(.tab, .host_user_key, null);
        try expectEqual(if (count == 1) @as(usize, 0) else count - 1, dialog.form.field);
        try dialog.handleKey(.tab, .host_user_key, null);
        try expectEqual(@as(usize, 0), dialog.form.field);
        dialog.layer = .editor;
        dialog.form.reset();
    }
}

test "FLD-EDT-001.I3 TUI-NAV-001.I8 template init Shift+Tab reverse-toggles override/copy" {
    // @test(FLD-EDT-001.I3#899e9392)
    // @test(TUI-NAV-001.I8#020bb9bb)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/go.yaml", .data = "schemaVersion: 1\nagent: claude\nworkspace: .\n" });
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    const tdir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(tdir);
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{ .io = std.testing.io, .local_path = local, .templates_dir = tdir });
    defer dialog.deinit();
    try expectEqual(Layer.template_init, dialog.layer);
    try expectEqual(templates.Mode.override, dialog.template_mode);
    try dialog.handleKey(.backtab, .host_user_key, null);
    try expectEqual(templates.Mode.copy, dialog.template_mode);
    try dialog.handleKey(.backtab, .host_user_key, null);
    try expectEqual(templates.Mode.override, dialog.template_mode);
    try dialog.handleKey(.tab, .host_user_key, null);
    try expectEqual(templates.Mode.copy, dialog.template_mode);
}

test "FLD-EDT-001.I3 profile picker lists sbx profiles and applies selection" {
    // @test(FLD-EDT-001.I3#899e9392)
    // @test(FLD-EDT-001.I9#cf3ad5cb)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_profiles_json = "{\"profiles\":[{\"name\":\"developer\"},{\"name\":\"reviewer\"}]}",
    });
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{
        .io = std.testing.io,
        .local_path = local,
        .backend = fake.asBackend(),
        .sandbox_name = "demo",
    });
    defer dialog.deinit();
    dialog.model.selectSection(.options);
    dialog.model.selected_row = 4;

    try dialog.handleKey(.enter, .host_user_key, null);
    try expectEqual(Layer.profile_picker, dialog.layer);
    try expectEqual(@as(usize, 1), fake.policy_profile_list_calls);
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "Select Policy Profile"));
    try expect(try screenContains(allocator, &screen, "developer"));
    try expect(try screenContains(allocator, &screen, "reviewer"));
    try expect(try screenContains(allocator, &screen, "(manual entry...)"));
    try expect(try screenContains(allocator, &screen, "(unset)"));

    // Initial picker row is manual entry; Up selects reviewer.
    try dialog.handleKey(.up, .host_user_key, null);
    try dialog.handleKey(.enter, .host_user_key, null);
    try expectEqual(Layer.editor, dialog.layer);
    try expectEqualStrings("reviewer", dialog.model.optionValue("profile").?);

    // 'm' opens the manual text fallback from the picker.
    try dialog.handleKey(.enter, .host_user_key, null);
    try expectEqual(Layer.profile_picker, dialog.layer);
    try dialog.handleKey(.{ .char = 'm' }, .host_user_key, null);
    try expectEqual(Layer.input_form, dialog.layer);
    while (dialog.form.text(0).len > 0) try dialog.handleKey(.backspace, .host_user_key, null);
    for ("custom") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, null);
    try dialog.handleKey(.enter, .host_user_key, null);
    try expectEqual(Layer.editor, dialog.layer);
    try expectEqualStrings("custom", dialog.model.optionValue("profile").?);

    // Selecting (unset) removes sandboxOptions.profile.
    try dialog.handleKey(.enter, .host_user_key, null);
    try expectEqual(Layer.profile_picker, dialog.layer);
    try dialog.handleKey(.down, .host_user_key, null);
    try dialog.handleKey(.enter, .host_user_key, null);
    try expectEqual(Layer.editor, dialog.layer);
    try expect(dialog.model.optionValue("profile") == null);
}

test "FLD-EDT-001.I3 profile picker degrades to manual text form when no profiles exist" {
    // @test(FLD-EDT-001.I3#899e9392)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{
        .io = std.testing.io,
        .local_path = local,
        .backend = fake.asBackend(),
        .sandbox_name = "demo",
    });
    defer dialog.deinit();
    dialog.model.selectSection(.options);
    dialog.model.selected_row = 4;
    try dialog.handleKey(.enter, .host_user_key, null);
    try expectEqual(Layer.input_form, dialog.layer);
    for ("developer") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, null);
    try dialog.handleKey(.enter, .host_user_key, null);
    try expectEqual(Layer.editor, dialog.layer);
    try expectEqualStrings("developer", dialog.model.optionValue("profile").?);
    try expectEqual(@as(usize, 1), fake.policy_profile_list_calls);
}

test "FLD-EDT-001.I3 Network lists effective sbx rules read-only with default kit and sandbox badges" {
    // @test(FLD-EDT-001.I3#899e9392)
    // @test(FLD-POL-001.I7#efcf0a0d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    const rules_json =
        \\{"rules":[
        \\  {"id":"default-deny-all","policy_name":"default-deny-all","scope":"global","resource_type":"network","decision":"deny","resources":["**"],"status":"active","editable":false},
        \\  {"id":"kit-1","policy_name":"kit:demo","scope":"sandbox:demo","resource_type":"network","decision":"allow","resources":["api.github.com:443"],"status":"active","editable":false,"provenance":{"created_via":"provisioned","source":"sandboxes"}},
        \\  {"id":"local-1","scope":"sandbox:demo","resource_type":"network","decision":"allow","resources":["custom.example.com"],"status":"active","editable":true,"provenance":{"created_via":"added"}},
        \\  {"id":"inactive-1","scope":"sandbox:demo","resource_type":"network","decision":"allow","resources":["inactive.example.com"],"status":"inactive","editable":true},
        \\  {"id":"fs-1","scope":"global","resource_type":"filesystem:read","decision":"allow","resources":["**"],"status":"active"}
        \\]}
    ;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .policy_ls_json = rules_json });
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{
        .io = std.testing.io,
        .local_path = local,
        .backend = fake.asBackend(),
        .sandbox_name = "demo",
    });
    defer dialog.deinit();

    try dialog.handleKey(.{ .char = '3' }, .host_user_key, null);
    try expectEqual(editor_model.Section.network, dialog.model.section);
    try expectEqual(@as(usize, 1), fake.policy_list_calls);
    try expectEqual(@as(usize, 3), dialog.model.effectivePolicyCount());
    try expectEqual(@as(usize, 4), dialog.model.rowCount());

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 28, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.renderIntoWindow(rootWindow(&screen));
    try expect(try screenContains(allocator, &screen, "[ALLOW] api.github.com:443"));
    try expect(try screenContains(allocator, &screen, "(sbx: kit)"));
    try expect(try screenContains(allocator, &screen, "[ALLOW] custom.example.com"));
    try expect(try screenContains(allocator, &screen, "(sbx: sandbox)"));
    try expect(try screenContains(allocator, &screen, "[DENY] **"));
    try expect(try screenContains(allocator, &screen, "(sbx: default)"));

    // Effective sbx rows are read-only.
    dialog.model.selected_row = 1;
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, null);
    try expect(dialog.model.inlineError() != null);
    try expect(std.mem.indexOf(u8, dialog.model.inlineError().?, "read-only") != null);

    // Import still copies only active sandbox-scoped editable rules into .perithek.yaml.
    try dialog.handleKey(.{ .char = 'i' }, .host_user_key, null);
    try expectEqual(@as(usize, 1), dialog.model.policies().allow.len);
    try expectEqualStrings("custom.example.com", dialog.model.policies().allow[0]);
    try expectEqual(@as(usize, 3), dialog.model.effectivePolicyCount());
    try expectEqual(@as(usize, 5), dialog.model.rowCount());
    try expectEqual(@as(usize, 3), fake.policy_list_calls);
}

test "REVIEW-BUG folders template-init candidate change keeps stale override mode" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/a.yaml", .data = "schemaVersion: 1\nagent: claude\nworkspace: .\n" });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{
        .io = std.testing.io,
        .local_path = local_path,
        .templates_dir = templates_dir,
        .workdir_basename = "app",
    });
    defer dialog.deinit();
    try std.testing.expectEqual(Layer.template_init, dialog.layer);
    try std.testing.expectEqual(templates.Mode.override, dialog.template_mode);
    try dialog.handleKey(.down, .host_user_key, null);
    try std.testing.expectEqual(templates.Mode.copy, dialog.template_mode);
}

test "REVIEW-BUG folders unsaved guard closes editor when saveAll fails without inline error" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{
        .io = std.testing.io,
        .local_path = local_path,
        .workdir_basename = "app",
    });
    defer dialog.deinit();
    try dialog.model.setOptionValue("cpus", "4");
    try tmp.dir.deleteFile(std.testing.io, "sbxenv.yaml");
    try tmp.dir.createDirPath(std.testing.io, "sbxenv.yaml");
    try dialog.handleKey(.escape, .host_user_key, null);
    try std.testing.expectEqual(Layer.unsaved_guard, dialog.layer);
    try dialog.handleKey(.{ .char = 's' }, .host_user_key, null);
    try std.testing.expectEqual(Layer.unsaved_guard, dialog.layer);
    try std.testing.expect(!dialog.close_requested);
    try std.testing.expect(dialog.model.inlineError() != null);
}

test "REVIEW-BUG folders session Ctrl+Q closes dirty editor without unsaved guard" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var dialog = try EditorDialog.init(allocator, std.testing.io, .{
        .io = std.testing.io,
        .local_path = local_path,
        .workdir_basename = "app",
        .session_mode = true,
    });
    defer dialog.deinit();
    try dialog.model.setOptionValue("cpus", "4");
    try dialog.handleKey(.ctrl_q, .host_user_key, null);
    try std.testing.expectEqual(Layer.unsaved_guard, dialog.layer);
    try std.testing.expect(!dialog.close_requested);
}
