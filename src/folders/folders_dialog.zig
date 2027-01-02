const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");
const terminal = @import("terminal");
const tui = @import("tui");
const vaxis = @import("vaxis");
const branch_store = @import("store.zig");
const sidecar_mod = @import("sidecar.zig");
const yaml_codec = @import("yaml_codec.zig");
const recreate = @import("recreate.zig");

const max_file_bytes: usize = 1024 * 1024;
const max_path_bytes: usize = std.fs.max_path_bytes;

/// Normalized key input for the Folders dialog state machine.
pub const Key = union(enum) {
    up,
    down,
    page_up,
    page_down,
    tab,
    shift_tab,
    escape,
    enter,
    backspace,
    char: u8,
};

/// Focused field inside the Add Mount form.
pub const AddField = enum { host_path, target_path, read_only };

/// Nested modal layer inside the Folders dialog (`FLD-REC-001.I1..I8`).
pub const Layer = enum {
    root,
    add_form,
    edit_form,
    confirm_recreate,
    recreating,
    recovery_error,
};

/// Pending mount edit awaiting destructive confirmation.
pub const PendingAction = enum { add, edit, remove, toggle };

/// Explicit error set for Folders dialog public operations.
pub const Error = error{
    OutOfMemory,
    ExplicitHostUserActionRequired,
};

/// Fixed-capacity Add Mount form state.
pub const AddForm = struct {
    field: AddField = .host_path,
    host_buf: [max_path_bytes]u8 = @splat(0),
    host_len: usize = 0,
    target_buf: [max_path_bytes]u8 = @splat(0),
    target_len: usize = 0,
    read_only: bool = true,

    pub fn host(self: *const AddForm) []const u8 {
        return self.host_buf[0..self.host_len];
    }

    pub fn target(self: *const AddForm) []const u8 {
        return self.target_buf[0..self.target_len];
    }

    pub fn reset(self: *AddForm) void {
        self.field = .host_path;
        @memset(&self.host_buf, 0);
        self.host_len = 0;
        @memset(&self.target_buf, 0);
        self.target_len = 0;
        self.read_only = true;
    }

    pub fn advanceField(self: *AddForm) void {
        self.field = switch (self.field) {
            .host_path => .target_path,
            .target_path => .read_only,
            .read_only => .host_path,
        };
    }

    pub fn retreatField(self: *AddForm) void {
        self.field = switch (self.field) {
            .host_path => .read_only,
            .read_only => .target_path,
            .target_path => .host_path,
        };
    }

    pub fn toggleReadOnly(self: *AddForm) void {
        self.read_only = !self.read_only;
    }

    pub fn appendChar(self: *AddForm, ch: u8) error{ TooLong, NotEditable }!void {
        switch (self.field) {
            .host_path => {
                if (self.host_len >= self.host_buf.len) return error.TooLong;
                self.host_buf[self.host_len] = ch;
                self.host_len += 1;
            },
            .target_path => {
                if (self.target_len >= self.target_buf.len) return error.TooLong;
                self.target_buf[self.target_len] = ch;
                self.target_len += 1;
            },
            .read_only => return error.NotEditable,
        }
    }

    pub fn backspace(self: *AddForm) void {
        switch (self.field) {
            .host_path => if (self.host_len > 0) {
                self.host_len -= 1;
                self.host_buf[self.host_len] = 0;
            },
            .target_path => if (self.target_len > 0) {
                self.target_len -= 1;
                self.target_buf[self.target_len] = 0;
            },
            .read_only => {},
        }
    }
};

/// Options for constructing a Folders dialog.
pub const Options = struct {
    local_path: []const u8 = "./sbxenv.yaml",
    templates_dir: ?[]const u8 = null,
    write_hooks: branch_store.Hooks = .{},
};

fn isAsciiWhitespace(ch: u8) bool {
    return ch == ' ' or ch == '\t' or ch == '\n' or ch == '\r' or ch == 0x0B or ch == 0x0C;
}

fn stripTrailingSlash(path: []const u8) []const u8 {
    var end = path.len;
    while (end > 1 and path[end - 1] == '/') end -= 1;
    return path[0..end];
}

fn pathWithin(path: []const u8, root: []const u8) bool {
    const p = stripTrailingSlash(path);
    const r = stripTrailingSlash(root);
    if (r.len == 1 and r[0] == '/') return p.len >= 1 and p[0] == '/';
    if (p.len == r.len) return std.mem.eql(u8, p, r);
    return p.len > r.len and std.mem.startsWith(u8, p, r) and p[r.len] == '/';
}

fn freeMounts(allocator: std.mem.Allocator, mounts: []yaml_codec.Mount) void {
    for (mounts) |*mount| mount.deinit(allocator);
    if (mounts.len > 0) allocator.free(mounts);
}

fn cloneMounts(allocator: std.mem.Allocator, mounts: []const yaml_codec.Mount) error{OutOfMemory}![]yaml_codec.Mount {
    const out = allocator.alloc(yaml_codec.Mount, mounts.len) catch return error.OutOfMemory;
    var filled: usize = 0;
    errdefer {
        for (out[0..filled]) |*mount| mount.deinit(allocator);
        if (out.len > 0) allocator.free(out);
    }
    for (mounts, 0..) |mount, index| {
        const path = allocator.dupe(u8, mount.path) catch return error.OutOfMemory;
        errdefer allocator.free(path);
        const target: ?[]u8 = if (mount.target) |t|
            (allocator.dupe(u8, t) catch return error.OutOfMemory)
        else
            null;
        out[index] = .{ .path = path, .target = target, .read_only = mount.read_only };
        filled = index + 1;
    }
    return out;
}

fn mountEqual(a: yaml_codec.Mount, b: yaml_codec.Mount) bool {
    if (a.read_only != b.read_only) return false;
    if (!std.mem.eql(u8, a.path, b.path)) return false;
    const ta: ?[]const u8 = if (a.target) |t| (if (t.len > 0) t else null) else null;
    const tb: ?[]const u8 = if (b.target) |t| (if (t.len > 0) t else null) else null;
    if (ta == null or tb == null) return ta == null and tb == null;
    return std.mem.eql(u8, ta.?, tb.?);
}

fn containsMountIn(list: []const yaml_codec.Mount, candidate: yaml_codec.Mount) bool {
    for (list) |existing| {
        if (mountEqual(existing, candidate)) return true;
    }
    return false;
}

fn joinTemplatePath(allocator: std.mem.Allocator, templates_dir: []const u8, filename: []const u8) error{OutOfMemory}![]u8 {
    const base = std.mem.trimEnd(u8, templates_dir, "/");
    if (base.len == 0) return std.fmt.allocPrint(allocator, "/{s}", .{filename}) catch error.OutOfMemory;
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ base, filename }) catch error.OutOfMemory;
}

fn execToken(source: []const u8) []const u8 {
    const trimmed = std.mem.trimStart(u8, source, " \t\r\n\x0b\x0c");
    var end: usize = 0;
    while (end < trimmed.len and !isAsciiWhitespace(trimmed[end])) end += 1;
    return trimmed[0..end];
}

const LoadError = error{
    OutOfMemory,
    ReadFailed,
    MalformedEnvironment,
    TemplateUnavailable,
};

const CheckError = error{ OutOfMemory, SecretListFailed };

/// Folders modal state machine and hot recreation controller (`FLD-REC-001`).
/// @implements(FLD-REC-001#d70ea160)
/// @implements(FLD-REC-001.I1#22e1bafe)
/// @implements(SEC-AUT-001.I1#84559aa1)
pub const FoldersDialog = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    sandbox_name: []u8,
    local_path: []u8,
    templates_dir: ?[]u8 = null,
    selected: usize = 0,
    layer: Layer = .root,
    primary_workspace: ?[]u8 = null,
    local_mounts: []yaml_codec.Mount = &.{},
    inherited_mounts: []yaml_codec.Mount = &.{},
    merged_doc: ?yaml_codec.Document = null,
    form: AddForm = .{},
    edit_index: ?usize = null,
    pending_mounts: ?[]yaml_codec.Mount = null,
    pending_action: ?PendingAction = null,
    error_text: ?[]u8 = null,
    notice_text: ?[]u8 = null,
    recreate_state: recreate.State,
    write_hooks: branch_store.Hooks = .{},
    spinner_frame: usize = 0,
    visible_rows: usize = 1,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        sandbox_name: []const u8,
        options: Options,
    ) Error!FoldersDialog {
        const owned_sandbox = allocator.dupe(u8, sandbox_name) catch return error.OutOfMemory;
        errdefer allocator.free(owned_sandbox);
        const owned_local = allocator.dupe(u8, options.local_path) catch return error.OutOfMemory;
        errdefer allocator.free(owned_local);
        const owned_templates: ?[]u8 = if (options.templates_dir) |tdir|
            (allocator.dupe(u8, tdir) catch return error.OutOfMemory)
        else
            null;
        return .{
            .allocator = allocator,
            .io = io,
            .sandbox_name = owned_sandbox,
            .local_path = owned_local,
            .templates_dir = owned_templates,
            .recreate_state = recreate.State.init(allocator),
            .write_hooks = options.write_hooks,
        };
    }

    pub fn deinit(self: *FoldersDialog) void {
        self.freeLoaded();
        self.freePending();
        self.clearFeedback();
        self.form.reset();
        self.recreate_state.deinit();
        self.allocator.free(self.sandbox_name);
        self.allocator.free(self.local_path);
        if (self.templates_dir) |tdir| self.allocator.free(tdir);
        self.* = undefined;
    }

    fn freeLoaded(self: *FoldersDialog) void {
        if (self.primary_workspace) |primary| self.allocator.free(primary);
        self.primary_workspace = null;
        freeMounts(self.allocator, self.local_mounts);
        self.local_mounts = &.{};
        freeMounts(self.allocator, self.inherited_mounts);
        self.inherited_mounts = &.{};
        if (self.merged_doc) |*doc| {
            doc.deinit(self.allocator);
            self.merged_doc = null;
        }
    }

    fn freePending(self: *FoldersDialog) void {
        if (self.pending_mounts) |mounts| {
            freeMounts(self.allocator, mounts);
            self.pending_mounts = null;
        }
        self.pending_action = null;
        self.edit_index = null;
    }

    fn clearError(self: *FoldersDialog) void {
        if (self.error_text) |text| self.allocator.free(text);
        self.error_text = null;
    }

    fn clearNotice(self: *FoldersDialog) void {
        if (self.notice_text) |text| self.allocator.free(text);
        self.notice_text = null;
    }

    fn clearFeedback(self: *FoldersDialog) void {
        self.clearError();
        self.clearNotice();
    }

    pub fn inlineError(self: *const FoldersDialog) ?[]const u8 {
        return self.error_text;
    }

    pub fn notice(self: *const FoldersDialog) ?[]const u8 {
        return self.notice_text;
    }

    fn setError(self: *FoldersDialog, text: []const u8) Error!void {
        const clean = security.display.sanitizeUiText(self.allocator, text) catch return error.OutOfMemory;
        if (self.error_text) |old| self.allocator.free(old);
        self.error_text = clean;
        self.clearNotice();
    }

    fn setErrorFmt(self: *FoldersDialog, comptime fmt: []const u8, args: anytype) Error!void {
        const raw = std.fmt.allocPrint(self.allocator, fmt, args) catch return error.OutOfMemory;
        defer self.allocator.free(raw);
        try self.setError(raw);
    }

    fn setNoticeFmt(self: *FoldersDialog, comptime fmt: []const u8, args: anytype) Error!void {
        const raw = std.fmt.allocPrint(self.allocator, fmt, args) catch return error.OutOfMemory;
        defer self.allocator.free(raw);
        const clean = security.display.sanitizeUiText(self.allocator, raw) catch return error.OutOfMemory;
        if (self.notice_text) |old| self.allocator.free(old);
        self.notice_text = clean;
        self.clearError();
    }

    /// Refresh local + inherited mounts from `./sbxenv.yaml` and its template.
    /// Also clears transient cached UI state and any stale pending edits.
    pub fn refresh(self: *FoldersDialog) Error!void {
        self.freeLoaded();
        self.freePending();
        self.clearFeedback();
        self.form.reset();
        self.edit_index = null;
        self.recreate_state.reset();
        self.layer = .root;
        self.selected = 0;
        self.loadFromDisk() catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ReadFailed => {
                try self.setError("failed to read local sbxenv.yaml");
                return;
            },
            error.MalformedEnvironment => {
                try self.setError("local sbxenv.yaml or template is malformed");
                return;
            },
            error.TemplateUnavailable => {
                try self.setError("referenced sbxenv template is unavailable");
                return;
            },
        };
        self.clampSelected();
    }

    fn loadFromDisk(self: *FoldersDialog) LoadError!void {
        const allocator = self.allocator;
        const local_bytes = std.Io.Dir.cwd().readFileAlloc(
            self.io,
            self.local_path,
            allocator,
            .limited(max_file_bytes),
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ReadFailed,
        };
        defer allocator.free(local_bytes);

        var local_doc = yaml_codec.Document.parse(allocator, local_bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.MalformedEnvironment,
        };
        var local_doc_owned = true;
        defer if (local_doc_owned) local_doc.deinit(allocator);

        const local_mounts = local_doc.additionalWorkspaces(allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.MalformedEnvironment,
        };
        errdefer freeMounts(allocator, local_mounts);

        var merged_doc: yaml_codec.Document = undefined;
        const resolved_template = sidecar_mod.resolveTemplateFilename(allocator, self.io, self.local_path, local_doc.templateFilename()) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.MalformedEnvironment,
        };
        defer if (resolved_template) |tpl| allocator.free(tpl);
        if (resolved_template) |filename| {
            yaml_codec.validateTemplateFilename(filename) catch return error.MalformedEnvironment;
            const templates_dir = self.templates_dir orelse return error.TemplateUnavailable;
            const template_path = joinTemplatePath(allocator, templates_dir, filename) catch return error.OutOfMemory;
            defer allocator.free(template_path);
            const template_bytes = std.Io.Dir.cwd().readFileAlloc(
                self.io,
                template_path,
                allocator,
                .limited(max_file_bytes),
            ) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.TemplateUnavailable,
            };
            defer allocator.free(template_bytes);
            merged_doc = yaml_codec.Document.parse(allocator, template_bytes) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.MalformedEnvironment,
            };
            errdefer merged_doc.deinit(allocator);
            merged_doc.mergeOverlay(allocator, &local_doc) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.MalformedEnvironment,
            };
        } else {
            merged_doc = local_doc;
            local_doc_owned = false;
        }

        const primary: ?[]u8 = if (merged_doc.primaryWorkspace()) |value|
            (allocator.dupe(u8, value) catch return error.OutOfMemory)
        else
            null;
        errdefer if (primary) |p| allocator.free(p);

        const merged_mounts = merged_doc.additionalWorkspaces(allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.MalformedEnvironment,
        };
        var consumed: usize = 0;
        defer {
            for (merged_mounts[consumed..]) |*mount| mount.deinit(allocator);
            if (merged_mounts.len > 0) allocator.free(merged_mounts);
        }
        var inherited_list: std.ArrayList(yaml_codec.Mount) = .empty;
        errdefer {
            for (inherited_list.items) |*mount| mount.deinit(allocator);
            inherited_list.deinit(allocator);
        }
        for (merged_mounts) |*mount_ptr| {
            if (containsMountIn(local_mounts, mount_ptr.*)) {
                mount_ptr.deinit(allocator);
                consumed += 1;
                continue;
            }
            inherited_list.append(allocator, mount_ptr.*) catch return error.OutOfMemory;
            consumed += 1;
        }
        const inherited_slice = inherited_list.toOwnedSlice(allocator) catch return error.OutOfMemory;

        self.primary_workspace = primary;
        self.local_mounts = local_mounts;
        self.inherited_mounts = inherited_slice;
        self.merged_doc = merged_doc;
    }

    pub fn totalRows(self: *const FoldersDialog) usize {
        return 1 + self.inherited_mounts.len + self.effectiveMounts().len;
    }

    /// Current working mount list: staged changes when present, else disk state.
    fn effectiveMounts(self: *const FoldersDialog) []const yaml_codec.Mount {
        return self.pending_mounts orelse self.local_mounts;
    }

    fn hasStagedChanges(self: *const FoldersDialog) bool {
        return self.pending_mounts != null;
    }

    /// Page size for PageUp/PageDown: `max(1, visible_rows - 1)`.
    pub fn pageSize(self: *const FoldersDialog) usize {
        if (self.visible_rows <= 1) return 1;
        return self.visible_rows - 1;
    }

    fn movePage(self: *FoldersDialog, forward: bool) void {
        const total = self.totalRows();
        if (total == 0) {
            self.selected = 0;
            return;
        }
        const step: isize = @intCast(self.pageSize());
        const delta: isize = if (forward) step else -step;
        const last: isize = @intCast(total - 1);
        const current: isize = @intCast(self.selected);
        self.selected = @intCast(std.math.clamp(current + delta, 0, last));
    }

    fn clampSelected(self: *FoldersDialog) void {
        const total = self.totalRows();
        if (total == 0) {
            self.selected = 0;
        } else if (self.selected >= total) {
            self.selected = total - 1;
        }
    }

    fn localIndexForRow(self: *const FoldersDialog, row: usize) ?usize {
        const base = 1 + self.inherited_mounts.len;
        if (row < base) return null;
        const idx = row - base;
        if (idx >= self.effectiveMounts().len) return null;
        return idx;
    }

    fn openAddForm(self: *FoldersDialog) void {
        self.clearFeedback();
        self.form.reset();
        self.edit_index = null;
        self.layer = .add_form;
    }

    fn openEditForm(self: *FoldersDialog) Error!void {
        self.clearFeedback();
        if (self.selected == 0) {
            try self.setError("refused: primary workspace mount cannot be edited");
            return;
        }
        const local_index = self.localIndexForRow(self.selected) orelse {
            try self.setError("refused: inherited template mount cannot be edited from local sbxenv.yaml");
            return;
        };
        const mounts = self.effectiveMounts();
        const mount = mounts[local_index];
        if (mount.path.len > self.form.host_buf.len or
            (mount.target != null and mount.target.?.len > self.form.target_buf.len))
        {
            try self.setError("path input exceeds maximum length");
            return;
        }
        self.form.reset();
        @memcpy(self.form.host_buf[0..mount.path.len], mount.path);
        self.form.host_len = mount.path.len;
        if (mount.target) |target| {
            @memcpy(self.form.target_buf[0..target.len], target);
            self.form.target_len = target.len;
        }
        self.form.read_only = mount.read_only;
        self.form.field = .host_path;
        self.edit_index = local_index;
        self.layer = .edit_form;
    }

    fn openConfirmPending(self: *FoldersDialog, pending: []yaml_codec.Mount, action: PendingAction) void {
        self.freePending();
        self.pending_mounts = pending;
        self.pending_action = action;
        self.clearFeedback();
        self.clampSelected();
        self.layer = .confirm_recreate;
    }

    fn cancelPendingConfirm(self: *FoldersDialog) void {
        self.freePending();
        self.form.reset();
        self.clearFeedback();
        self.clampSelected();
        self.layer = .root;
    }

    fn realPathAny(self: *FoldersDialog, path: []const u8, buf: *[max_path_bytes]u8) ?[]const u8 {
        const len = if (std.fs.path.isAbsolute(path))
            std.Io.Dir.realPathFileAbsolute(self.io, path, buf) catch return null
        else
            std.Io.Dir.cwd().realPathFile(self.io, path, buf) catch return null;
        if (len == 0) return null;
        return buf[0..len];
    }

    /// Resolve the directory containing `local_path` (fallback cwd) so relative
    /// workspace mounts resolve the same way the secrets manager validates them.
    fn localBaseDir(self: *FoldersDialog) error{OutOfMemory}![]u8 {
        var cwd_buf: [max_path_bytes]u8 = undefined;
        const cwd_len = std.Io.Dir.cwd().realPath(self.io, &cwd_buf) catch 0;
        const cwd_real = if (cwd_len > 0) cwd_buf[0..cwd_len] else "/";
        const local_dir = std.fs.path.dirname(self.local_path) orelse ".";
        if (std.fs.path.isAbsolute(local_dir)) {
            return std.fs.path.resolveAlloc(self.allocator, &.{local_dir}) catch error.OutOfMemory;
        }
        return std.fs.path.resolveAlloc(self.allocator, &.{ cwd_real, local_dir }) catch error.OutOfMemory;
    }

    fn normalizedExistingPath(self: *FoldersDialog, path: []const u8) error{OutOfMemory}![]u8 {
        const local_base = try self.localBaseDir();
        defer self.allocator.free(local_base);
        const resolved = if (std.fs.path.isAbsolute(path))
            (self.allocator.dupe(u8, path) catch return error.OutOfMemory)
        else
            (std.fs.path.resolveAlloc(self.allocator, &.{ local_base, path }) catch return error.OutOfMemory);
        defer self.allocator.free(resolved);
        var buf: [max_path_bytes]u8 = undefined;
        if (self.realPathAny(resolved, &buf)) |real| {
            return self.allocator.dupe(u8, real) catch error.OutOfMemory;
        }
        return std.fs.path.resolveAlloc(self.allocator, &.{resolved}) catch error.OutOfMemory;
    }

    fn isDuplicateMount(self: *FoldersDialog, canonical_path: []const u8, target: ?[]const u8, skip_local_index: ?usize) Error!bool {
        const candidate = stripTrailingSlash(canonical_path);
        if (self.primary_workspace) |primary| {
            const normalized = self.normalizedExistingPath(primary) catch return error.OutOfMemory;
            defer self.allocator.free(normalized);
            if (std.mem.eql(u8, candidate, stripTrailingSlash(normalized))) return true;
        }
        for (self.effectiveMounts(), 0..) |mount, index| {
            if (skip_local_index != null and skip_local_index.? == index) continue;
            const normalized = self.normalizedExistingPath(mount.path) catch return error.OutOfMemory;
            defer self.allocator.free(normalized);
            if (std.mem.eql(u8, candidate, stripTrailingSlash(normalized))) return true;
            if (target != null and mount.target != null and mount.target.?.len > 0 and std.mem.eql(u8, target.?, mount.target.?)) return true;
        }
        for (self.inherited_mounts) |mount| {
            const normalized = self.normalizedExistingPath(mount.path) catch return error.OutOfMemory;
            defer self.allocator.free(normalized);
            if (std.mem.eql(u8, candidate, stripTrailingSlash(normalized))) return true;
            if (target != null and mount.target != null and mount.target.?.len > 0 and std.mem.eql(u8, target.?, mount.target.?)) return true;
        }
        return false;
    }

    fn candidateMatchesMount(candidate: []const u8, mount_abs: []const u8, mount_real: ?[]const u8) bool {
        if (candidate.len == 0) return false;
        if (pathWithin(candidate, mount_abs)) return true;
        if (mount_real) |real| {
            if (pathWithin(candidate, real)) return true;
        }
        return false;
    }

    fn executableInsideMount(self: *FoldersDialog, token: []const u8, mount_abs: []const u8, mount_real: ?[]const u8) CheckError!bool {
        if (candidateMatchesMount(token, mount_abs, mount_real)) return true;
        const norm = std.fs.path.resolveAlloc(self.allocator, &.{token}) catch return error.OutOfMemory;
        defer self.allocator.free(norm);
        if (candidateMatchesMount(norm, mount_abs, mount_real)) return true;

        var real_buf: [max_path_bytes]u8 = undefined;
        if (self.realPathAny(token, &real_buf)) |real_exec| {
            if (candidateMatchesMount(real_exec, mount_abs, mount_real)) return true;
        }
        var parent_buf: [max_path_bytes]u8 = undefined;
        if (std.fs.path.dirname(token)) |dir| {
            if (self.realPathAny(dir, &parent_buf)) |parent_real| {
                if (candidateMatchesMount(parent_real, mount_abs, mount_real)) return true;
            }
        }
        var parent_norm_buf: [max_path_bytes]u8 = undefined;
        if (std.fs.path.dirname(norm)) |dir| {
            if (self.realPathAny(dir, &parent_norm_buf)) |parent_real| {
                if (candidateMatchesMount(parent_real, mount_abs, mount_real)) return true;
            }
        }
        return false;
    }

    /// True when a writable mount encloses any declared command-secret
    /// executable (`FLD-REC-001.E1`). Checks merged sbxenv declarations and
    /// live `sbx secret ls` command sources with raw, lexical, realpath(exec),
    /// and realpath(dirname(exec)) candidates against declared and realpath mount.
    fn writableMountEnclosesCommandSecret(self: *FoldersDialog, host: *tui.session.DialogHost, mount_path: []const u8) CheckError!bool {
        const local_base = self.localBaseDir() catch return error.OutOfMemory;
        defer self.allocator.free(local_base);
        const mount_abs = if (std.fs.path.isAbsolute(mount_path))
            (std.fs.path.resolveAlloc(self.allocator, &.{mount_path}) catch return error.OutOfMemory)
        else
            (std.fs.path.resolveAlloc(self.allocator, &.{ local_base, mount_path }) catch return error.OutOfMemory);
        defer self.allocator.free(mount_abs);
        var mount_real_buf: [max_path_bytes]u8 = undefined;
        const mount_real: ?[]const u8 = self.realPathAny(mount_abs, &mount_real_buf);

        if (self.merged_doc) |*doc| {
            const secrets = doc.listCommandSecrets(self.allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.SecretListFailed,
            };
            defer {
                for (secrets) |*item| item.deinit(self.allocator);
                if (secrets.len > 0) self.allocator.free(secrets);
            }
            for (secrets) |secret| {
                const token = execToken(secret.command);
                if (token.len == 0) continue;
                if (try self.executableInsideMount(token, mount_abs, mount_real)) return true;
            }
        }

        switch (host.backend.listSecrets(self.allocator, self.sandbox_name)) {
            .ok => |items| {
                defer sandbox.backend.freeItems(sandbox.backend.SecretEntry, self.allocator, items);
                for (items) |entry| {
                    const source = entry.source orelse continue;
                    if (source.len == 0) continue;
                    const token = execToken(source);
                    if (token.len == 0) continue;
                    if (try self.executableInsideMount(token, mount_abs, mount_real)) return true;
                }
            },
            .err => |be_val| {
                var be = be_val;
                be.deinit(self.allocator);
                return error.SecretListFailed;
            },
        }
        return false;
    }

    fn rejectWritableEnclosure(self: *FoldersDialog, host: *tui.session.DialogHost, mount_path: []const u8) Error!bool {
        const enclosed = self.writableMountEnclosesCommandSecret(host, mount_path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.SecretListFailed => {
                try self.setError("refused: could not verify command secret executables for writable mount");
                return true;
            },
        };
        if (enclosed) {
            try self.setError("refused: writable mount encloses a declared command secret executable");
            return true;
        }
        return false;
    }

    fn submitMountForm(self: *FoldersDialog, host: *tui.session.DialogHost, editing_index: ?usize) Error!void {
        self.clearFeedback();
        const raw_host = self.form.host();
        security.input.validateCliFolderMountHostPath(raw_host) catch {
            try self.setError("invalid host path");
            return;
        };
        var real_buf: [max_path_bytes]u8 = undefined;
        const canonical = self.realPathAny(raw_host, &real_buf) orelse {
            try self.setError("host path does not exist");
            return;
        };
        security.input.validateCliFolderMountHostPath(canonical) catch {
            try self.setError("invalid host path");
            return;
        };

        const raw_target = self.form.target();
        var target: ?[]const u8 = null;
        if (raw_target.len > 0) {
            security.input.validateContainerTargetPath(raw_target) catch {
                try self.setError("invalid container target path");
                return;
            };
            target = raw_target;
        }

        if (editing_index) |idx| {
            if (idx >= self.effectiveMounts().len) {
                try self.setError("refused: mount no longer exists");
                return;
            }
        }
        if (try self.isDuplicateMount(canonical, target, editing_index)) {
            try self.setError("refused: duplicate mount");
            return;
        }
        if (!self.form.read_only) {
            if (try self.rejectWritableEnclosure(host, canonical)) return;
        }

        const existing = self.effectiveMounts();
        const new_len = if (editing_index != null) existing.len else existing.len + 1;
        const new_list = self.allocator.alloc(yaml_codec.Mount, new_len) catch return error.OutOfMemory;
        var filled: usize = 0;
        errdefer {
            for (new_list[0..filled]) |*mount| mount.deinit(self.allocator);
            if (new_list.len > 0) self.allocator.free(new_list);
        }
        if (editing_index) |idx| {
            for (0..new_len) |index| {
                if (index == idx) {
                    const new_path = self.allocator.dupe(u8, canonical) catch return error.OutOfMemory;
                    const new_target: ?[]u8 = if (target) |t|
                        (self.allocator.dupe(u8, t) catch {
                            self.allocator.free(new_path);
                            return error.OutOfMemory;
                        })
                    else
                        null;
                    new_list[filled] = .{ .path = new_path, .target = new_target, .read_only = self.form.read_only };
                    filled += 1;
                    continue;
                }
                const mount = existing[index];
                const path = self.allocator.dupe(u8, mount.path) catch return error.OutOfMemory;
                errdefer self.allocator.free(path);
                const mount_target: ?[]u8 = if (mount.target) |t|
                    (self.allocator.dupe(u8, t) catch return error.OutOfMemory)
                else
                    null;
                new_list[filled] = .{ .path = path, .target = mount_target, .read_only = mount.read_only };
                filled += 1;
            }
        } else {
            for (existing) |mount| {
                const path = self.allocator.dupe(u8, mount.path) catch return error.OutOfMemory;
                errdefer self.allocator.free(path);
                const mount_target: ?[]u8 = if (mount.target) |t|
                    (self.allocator.dupe(u8, t) catch return error.OutOfMemory)
                else
                    null;
                new_list[filled] = .{ .path = path, .target = mount_target, .read_only = mount.read_only };
                filled += 1;
            }
            const new_path = self.allocator.dupe(u8, canonical) catch return error.OutOfMemory;
            const new_target: ?[]u8 = if (target) |t|
                (self.allocator.dupe(u8, t) catch {
                    self.allocator.free(new_path);
                    return error.OutOfMemory;
                })
            else
                null;
            new_list[filled] = .{ .path = new_path, .target = new_target, .read_only = self.form.read_only };
            filled += 1;
        }
        self.openConfirmPending(new_list, if (editing_index != null) .edit else .add);
        self.form.reset();
        self.edit_index = null;
    }

    fn submitAdd(self: *FoldersDialog, host: *tui.session.DialogHost) Error!void {
        try self.submitMountForm(host, null);
    }

    fn submitEdit(self: *FoldersDialog, host: *tui.session.DialogHost) Error!void {
        const idx = self.edit_index orelse {
            try self.setError("refused: no mount selected for edit");
            return;
        };
        try self.submitMountForm(host, idx);
    }

    fn handleAddFormKey(self: *FoldersDialog, key: Key, host: *tui.session.DialogHost) Error!void {
        const is_edit = self.layer == .edit_form;
        switch (key) {
            .escape => self.cancelSublayer(),
            .tab => self.form.advanceField(),
            .shift_tab => self.form.retreatField(),
            .backspace => self.form.backspace(),
            .enter => if (is_edit) try self.submitEdit(host) else try self.submitAdd(host),
            .char => |ch| {
                if (ch == ' ') {
                    self.form.toggleReadOnly();
                    return;
                }
                if (ch < 0x20 or ch > 0x7e) return;
                self.form.appendChar(ch) catch |err| switch (err) {
                    error.TooLong => try self.setError("path input exceeds maximum length"),
                    error.NotEditable => {},
                };
            },
            .up, .down, .page_up, .page_down => {},
        }
    }

    fn handleRootKey(self: *FoldersDialog, key: Key, host: *tui.session.DialogHost) Error!void {
        switch (key) {
            .up => {
                if (self.selected > 0) self.selected -= 1;
                self.clearError();
            },
            .down => {
                if (self.selected + 1 < self.totalRows()) self.selected += 1;
                self.clearError();
            },
            .page_up => {
                self.movePage(false);
                self.clearError();
            },
            .page_down => {
                self.movePage(true);
                self.clearError();
            },
            .char => |ch| switch (ch) {
                'k' => {
                    if (self.selected > 0) self.selected -= 1;
                    self.clearError();
                },
                'j' => {
                    if (self.selected + 1 < self.totalRows()) self.selected += 1;
                    self.clearError();
                },
                'a' => self.openAddForm(),
                'e' => try self.openEditForm(),
                'r' => try self.toggleSelected(host),
                'd' => try self.removeSelected(host),
                else => {},
            },
            .escape, .tab, .shift_tab, .enter, .backspace => {},
        }
    }

    fn toggleSelected(self: *FoldersDialog, host: *tui.session.DialogHost) Error!void {
        self.clearFeedback();
        if (self.selected == 0) {
            try self.setError("refused: primary workspace mount cannot be toggled");
            return;
        }
        const local_index = self.localIndexForRow(self.selected) orelse {
            try self.setError("refused: inherited template mount cannot be toggled from local sbxenv.yaml");
            return;
        };
        const pending = cloneMounts(self.allocator, self.effectiveMounts()) catch return error.OutOfMemory;
        errdefer freeMounts(self.allocator, pending);
        pending[local_index].read_only = !pending[local_index].read_only;
        if (!pending[local_index].read_only) {
            if (try self.rejectWritableEnclosure(host, pending[local_index].path)) {
                freeMounts(self.allocator, pending);
                return;
            }
        }
        self.openConfirmPending(pending, .toggle);
    }

    fn removeSelected(self: *FoldersDialog, host: *tui.session.DialogHost) Error!void {
        _ = host;
        self.clearFeedback();
        if (self.selected == 0) {
            try self.setError("refused: primary workspace mount cannot be removed");
            return;
        }
        const local_index = self.localIndexForRow(self.selected) orelse {
            try self.setError("refused: inherited template mount cannot be removed from local sbxenv.yaml");
            return;
        };
        const existing = self.effectiveMounts();
        const new_len = existing.len - 1;
        const pending = self.allocator.alloc(yaml_codec.Mount, new_len) catch return error.OutOfMemory;
        var filled: usize = 0;
        errdefer {
            for (pending[0..filled]) |*mount| mount.deinit(self.allocator);
            if (pending.len > 0) self.allocator.free(pending);
        }
        for (existing, 0..) |mount, index| {
            if (index == local_index) continue;
            const path = self.allocator.dupe(u8, mount.path) catch return error.OutOfMemory;
            errdefer self.allocator.free(path);
            const target: ?[]u8 = if (mount.target) |t|
                (self.allocator.dupe(u8, t) catch return error.OutOfMemory)
            else
                null;
            pending[filled] = .{ .path = path, .target = target, .read_only = mount.read_only };
            filled += 1;
        }
        self.openConfirmPending(pending, .remove);
    }

    fn workspaceMountsFromPending(self: *FoldersDialog, pending: []const yaml_codec.Mount) Error![]terminal.cli.WorkspaceMount {
        const out = self.allocator.alloc(terminal.cli.WorkspaceMount, pending.len) catch return error.OutOfMemory;
        for (pending, 0..) |mount, index| {
            out[index] = .{
                .path = mount.path,
                .target = if (mount.target) |t| (if (t.len > 0) t else null) else null,
                .read_only = mount.read_only,
            };
        }
        return out;
    }

    fn makeRecreateContext(
        self: *FoldersDialog,
        host: *tui.session.DialogHost,
        mounts: []const terminal.cli.WorkspaceMount,
    ) recreate.Context {
        const local_path = if (host.local_sbxenv_path.len > 0) host.local_sbxenv_path else self.local_path;
        return .{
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
        };
    }

    fn finishRecreationAttempt(self: *FoldersDialog, host: *tui.session.DialogHost, succeeded: bool) Error!void {
        if (succeeded) {
            host.router.finishRecreation(.succeeded) catch |log_err| security.log.warn("failed to update recreation state", log_err);
            const completed = self.recreate_state.last_completed_step;
            self.freePending();
            self.form.reset();
            self.layer = .root;
            self.refresh() catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.ExplicitHostUserActionRequired => {},
            };
            self.recreate_state.last_completed_step = completed;
            self.recreate_state.failed_step = null;
            self.recreate_state.clearError();
            return;
        }
        self.layer = .recovery_error;
        host.router.finishRecreation(.failed) catch |log_err| security.log.warn("failed to update recreation state", log_err);
    }

    fn beginRecreation(self: *FoldersDialog, host: *tui.session.DialogHost) Error!void {
        if (self.pending_mounts == null) {
            self.layer = .root;
            return;
        }
        self.recreate_state.reset();
        host.router.beginRecreation(.host_user_key) catch |log_err| security.log.warn("failed to begin recreation", log_err);
        self.layer = .recreating;
    }

    /// Execute exactly one recreation step, painting happens between calls by
    /// the session loop so the non-dismissible progress modal stays live.
    /// @implements(FLD-REC-001.I5#f6e28d80)
    pub fn stepRecreation(self: *FoldersDialog, host: *tui.session.DialogHost) Error!bool {
        if (self.layer != .recreating) return false;
        if (self.recreate_state.isComplete()) {
            try self.finishRecreationAttempt(host, true);
            return true;
        }
        const pending = self.pending_mounts orelse {
            self.layer = .root;
            return false;
        };
        const workspace_mounts = try self.workspaceMountsFromPending(pending);
        defer self.allocator.free(workspace_mounts);
        const ctx = self.makeRecreateContext(host, workspace_mounts);
        const ok = recreate.runOneStep(&ctx, &self.recreate_state);
        if (!ok) {
            try self.finishRecreationAttempt(host, false);
            return false;
        }
        if (self.recreate_state.isComplete()) {
            try self.finishRecreationAttempt(host, true);
        }
        return true;
    }

    /// Drive the current recreation attempt to completion or failure.
    pub fn runRecreationToCompletion(self: *FoldersDialog, host: *tui.session.DialogHost) Error!void {
        while (self.layer == .recreating) {
            const ok = try self.stepRecreation(host);
            if (!ok) return;
        }
    }

    /// Retry the failed recreation step after the recovery modal's `r` key.
    /// Enters the non-dismissible progress modal preserving `failed_step` and
    /// `last_completed_step`; the session loop advances one step per tick.
    /// @implements(FLD-REC-001.E2#67917890)
    pub fn beginRetry(self: *FoldersDialog, host: *tui.session.DialogHost) Error!void {
        if (self.layer != .recovery_error) return;
        if (self.pending_mounts == null) return;
        if (host.router.focus.dialog) |dlg| {
            if (dlg.layer != .recreating) {
                host.router.beginRecreation(.host_user_key) catch |log_err| security.log.warn("failed to begin recreation", log_err);
            }
        }
        self.layer = .recreating;
    }

    fn handleConfirmKey(self: *FoldersDialog, key: Key, host: *tui.session.DialogHost) Error!void {
        switch (key) {
            .enter => try self.beginRecreation(host),
            .escape => self.cancelPendingConfirm(),
            .up => {
                if (self.selected > 0) self.selected -= 1;
                self.clearError();
            },
            .down => {
                if (self.selected + 1 < self.totalRows()) self.selected += 1;
                self.clearError();
            },
            .char => |ch| switch (ch) {
                'y', 'Y' => try self.beginRecreation(host),
                'n', 'N' => self.cancelPendingConfirm(),
                'k' => {
                    if (self.selected > 0) self.selected -= 1;
                    self.clearError();
                },
                'j' => {
                    if (self.selected + 1 < self.totalRows()) self.selected += 1;
                    self.clearError();
                },
                // Stage additional local mount changes through the same
                // confirmation modal before committing once.
                'a' => self.openAddForm(),
                'e' => try self.openEditForm(),
                'r' => try self.toggleSelected(host),
                'd' => try self.removeSelected(host),
                else => {},
            },
            .page_up => {
                self.movePage(false);
                self.clearError();
            },
            .page_down => {
                self.movePage(true);
                self.clearError();
            },
            .tab, .shift_tab, .backspace => {},
        }
    }

    /// Handle one normalized key. Rejects non-host origins before any state
    /// mutation or backend call (`SEC-AUT-001`).
    /// @implements(SEC-AUT-001.I1#84559aa1)
    /// @implements(TUI-NAV-001.I8#020bb9bb)
    pub fn handleKey(
        self: *FoldersDialog,
        key: Key,
        origin: security.authz.Origin,
        host: *tui.session.DialogHost,
    ) Error!void {
        if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
        switch (self.layer) {
            .root => try self.handleRootKey(key, host),
            .add_form, .edit_form => try self.handleAddFormKey(key, host),
            .confirm_recreate => try self.handleConfirmKey(key, host),
            .recreating, .recovery_error => {},
        }
    }

    /// Paste printable text into the active Add form after host authz.
    /// @implements(SEC-AUT-001.I1#84559aa1)
    pub fn handlePaste(
        self: *FoldersDialog,
        text: []const u8,
        origin: security.authz.Origin,
    ) Error!void {
        if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
        if (self.layer != .add_form and self.layer != .edit_form) return;
        if (self.form.field == .read_only) return;
        for (text) |ch| {
            if (ch < 0x20 or ch > 0x7e) continue;
            self.form.appendChar(ch) catch |err| switch (err) {
                error.TooLong => {
                    try self.setError("path input exceeds maximum length");
                    return;
                },
                error.NotEditable => return,
            };
        }
    }

    /// Cancel the active sub-form or confirmation layer.
    pub fn cancelSublayer(self: *FoldersDialog) void {
        switch (self.layer) {
            .add_form, .edit_form => {
                self.form.reset();
                self.edit_index = null;
                self.clearFeedback();
                self.layer = if (self.pending_mounts != null) .confirm_recreate else .root;
            },
            .confirm_recreate => self.cancelPendingConfirm(),
            else => {},
        }
    }

    /// Close the modal and clear transient edit state.
    pub fn close(self: *FoldersDialog) void {
        self.freePending();
        self.form.reset();
        self.clearFeedback();
        self.selected = 0;
        self.layer = .root;
        self.recreate_state.reset();
    }
};

/// `vaxis` renderer for the Folders dialog with a persistent frame arena.
/// @implements(SEC-DSP-001.I1#537d2660)
pub const FoldersDialogRenderer = struct {
    arena: std.heap.ArenaAllocator,

    pub fn init(allocator: std.mem.Allocator) FoldersDialogRenderer {
        return .{ .arena = std.heap.ArenaAllocator.init(allocator) };
    }

    pub fn deinit(self: *FoldersDialogRenderer) void {
        self.arena.deinit();
        self.* = undefined;
    }

    fn cleanField(arena: std.mem.Allocator, text: []const u8) Error![]const u8 {
        return security.display.sanitizeUiText(arena, text) catch return error.OutOfMemory;
    }

    fn drawCleanText(
        win: vaxis.Window,
        col: u16,
        row: u16,
        text: []const u8,
        max_cols: u16,
        fg: tui.tokens.Rgb,
        bg: tui.tokens.Rgb,
        bold: bool,
    ) usize {
        if (max_cols == 0 or row >= win.height or col >= win.width) return 0;
        const limit: usize = @min(@as(usize, max_cols), @as(usize, win.width - col));
        if (limit == 0) return 0;
        const start: usize = col;
        var x: usize = col;
        const style = vaxis.Cell.Style{ .fg = fg.toVaxis(), .bg = bg.toVaxis(), .bold = bold };
        var iterator = vaxis.unicode.graphemeIterator(text);
        while (iterator.next()) |grapheme| {
            const bytes = text[grapheme.start .. grapheme.start + grapheme.len];
            const width = vaxis.gwidth.gwidth(bytes, .unicode);
            if (width == 0 or width > 2) continue;
            if (x + width > start + limit) break;
            win.writeCell(@intCast(x), row, .{
                .char = .{ .grapheme = bytes, .width = @intCast(width) },
                .style = style,
            });
            if (width == 2 and x + 1 < win.width) {
                win.writeCell(@intCast(x + 1), row, .{
                    .char = .{ .grapheme = " ", .width = 1 },
                    .style = style,
                });
            }
            x += width;
        }
        return x - start;
    }

    fn drawBorder(win: vaxis.Window, boundary: tui.tokens.Rgb, bg: tui.tokens.Rgb) void {
        const border_style = vaxis.Cell.Style{ .fg = boundary.toVaxis(), .bg = bg.toVaxis(), .bold = true };
        if (win.width == 0 or win.height == 0) return;
        var col: u16 = 0;
        while (col < win.width) : (col += 1) {
            if (win.height == 1) {
                const glyph: []const u8 = if (win.width == 1) "\u{2500}" else if (col == 0) "\u{256D}" else if (col == win.width - 1) "\u{256E}" else "\u{2500}";
                win.writeCell(col, 0, .{ .char = .{ .grapheme = glyph, .width = 1 }, .style = border_style });
                continue;
            }
            const top_glyph: []const u8 = if (win.width == 1) "\u{2500}" else if (col == 0) "\u{256D}" else if (col == win.width - 1) "\u{256E}" else "\u{2500}";
            const bottom_glyph: []const u8 = if (win.width == 1) "\u{2500}" else if (col == 0) "\u{2570}" else if (col == win.width - 1) "\u{256F}" else "\u{2500}";
            win.writeCell(col, 0, .{ .char = .{ .grapheme = top_glyph, .width = 1 }, .style = border_style });
            win.writeCell(col, win.height - 1, .{ .char = .{ .grapheme = bottom_glyph, .width = 1 }, .style = border_style });
        }
        if (win.height > 2) {
            var row: u16 = 1;
            while (row + 1 < win.height) : (row += 1) {
                win.writeCell(0, row, .{ .char = .{ .grapheme = "\u{2502}", .width = 1 }, .style = border_style });
                if (win.width > 1) {
                    win.writeCell(win.width - 1, row, .{ .char = .{ .grapheme = "\u{2502}", .width = 1 }, .style = border_style });
                }
            }
        }
    }

    fn scrollStart(selected: usize, total: usize, rows: usize) usize {
        if (rows == 0 or total <= rows) return 0;
        if (selected >= rows) return @min(selected - rows + 1, total - rows);
        return 0;
    }

    /// Draw the active Folders modal layer into `win`.
    pub fn drawIntoWindow(self: *FoldersDialogRenderer, win: vaxis.Window, dialog: *FoldersDialog) Error!void {
        if (win.width == 0 or win.height == 0) return;
        _ = self.arena.reset(.retain_capacity);
        const arena = self.arena.allocator();
        const theme = tui.tokens.activeTheme();
        const bg = theme.surface_panel;
        const fg = theme.text_primary;

        win.fill(.{
            .char = .{ .grapheme = " ", .width = 1 },
            .style = .{ .fg = fg.toVaxis(), .bg = bg.toVaxis() },
        });
        const boundary = switch (dialog.layer) {
            .confirm_recreate, .recovery_error => theme.border_danger,
            .recreating => theme.warning,
            else => theme.border_dialog,
        };
        drawBorder(win, boundary, bg);
        if (win.width < 6 or win.height < 4) return;

        const inner_x: u16 = 2;
        const inner_w: u16 = win.width - 4;
        if (inner_w == 0) return;
        switch (dialog.layer) {
            .root => try self.drawRoot(win, arena, dialog, inner_x, inner_w, bg),
            .add_form, .edit_form => try self.drawAddForm(win, arena, dialog, inner_x, inner_w, bg),
            .confirm_recreate => try self.drawConfirm(win, arena, dialog, inner_x, inner_w, bg),
            .recreating => try self.drawRecreating(win, arena, dialog, inner_x, inner_w, bg),
            .recovery_error => try self.drawRecovery(win, arena, dialog, inner_x, inner_w, bg),
        }
    }

    fn formatMountLine(
        arena: std.mem.Allocator,
        dialog: *const FoldersDialog,
        index: usize,
        selected: bool,
    ) Error![]const u8 {
        if (index == 0) {
            const raw_primary = dialog.primary_workspace orelse ".";
            const clean_primary = try cleanField(arena, raw_primary);
            return std.fmt.allocPrint(arena, "{s}Workspace: {s}  RW (primary)", .{
                if (selected) "> " else "  ",
                clean_primary,
            }) catch return error.OutOfMemory;
        }
        if (index <= dialog.inherited_mounts.len) {
            const mount = dialog.inherited_mounts[index - 1];
            const clean_path = try cleanField(arena, mount.path);
            const ro = if (mount.read_only) "RO (:ro)" else "RW";
            if (mount.target) |target| {
                const clean_target = try cleanField(arena, target);
                return std.fmt.allocPrint(arena, "{s}{s} -> {s}  {s}  (inherited)", .{
                    if (selected) "> " else "  ",
                    clean_path,
                    clean_target,
                    ro,
                }) catch return error.OutOfMemory;
            }
            return std.fmt.allocPrint(arena, "{s}{s}  {s}  (inherited)", .{
                if (selected) "> " else "  ",
                clean_path,
                ro,
            }) catch return error.OutOfMemory;
        }
        const local_index = index - 1 - dialog.inherited_mounts.len;
        const mount = dialog.effectiveMounts()[local_index];
        const clean_path = try cleanField(arena, mount.path);
        const ro = if (mount.read_only) "RO (:ro)" else "RW";
        if (mount.target) |target| {
            const clean_target = try cleanField(arena, target);
            return std.fmt.allocPrint(arena, "{s}{s} -> {s}  {s}", .{
                if (selected) "> " else "  ",
                clean_path,
                clean_target,
                ro,
            }) catch return error.OutOfMemory;
        }
        return std.fmt.allocPrint(arena, "{s}{s}  {s}", .{
            if (selected) "> " else "  ",
            clean_path,
            ro,
        }) catch return error.OutOfMemory;
    }

    fn drawMountRow(
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *const FoldersDialog,
        index: usize,
        row: u16,
        inner_x: u16,
        inner_w: u16,
        selected: bool,
        fg: tui.tokens.Rgb,
        bg: tui.tokens.Rgb,
    ) Error!void {
        const theme = tui.tokens.activeTheme();
        const row_bg = if (selected) theme.surface_selection else bg;
        if (selected) {
            var paint_x: u16 = 1;
            while (paint_x + 1 < win.width) : (paint_x += 1) {
                win.writeCell(paint_x, row, .{
                    .char = .{ .grapheme = " ", .width = 1 },
                    .style = .{ .bg = row_bg.toVaxis() },
                });
            }
        }
        const line = try formatMountLine(arena, dialog, index, selected);
        _ = drawCleanText(win, inner_x, row, line, inner_w, fg, row_bg, selected);
    }

    fn drawRoot(
        self: *FoldersDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *FoldersDialog,
        inner_x: u16,
        inner_w: u16,
        bg: tui.tokens.Rgb,
    ) Error!void {
        _ = self;
        const theme = tui.tokens.activeTheme();
        const fg = theme.text_primary;
        const clean_sandbox = try cleanField(arena, dialog.sandbox_name);
        const has_footer = win.height >= 6;
        const has_status = win.height >= 7;
        const content_top: u16 = 2;
        const content_bottom: u16 = if (has_status) win.height - 3 else if (has_footer) win.height - 2 else win.height - 1;
        const rows: usize = if (content_bottom > content_top) content_bottom - content_top else 0;
        dialog.visible_rows = if (rows > 0) rows else 1;
        const total = dialog.totalRows();
        const start = scrollStart(dialog.selected, total, rows);
        const title = if (total > rows and rows > 0) blk: {
            const end = @min(start + rows, total);
            break :blk std.fmt.allocPrint(arena, "Folders [sandbox: {s}] {d}-{d} / {d}", .{ clean_sandbox, start + 1, end, total }) catch return error.OutOfMemory;
        } else if (dialog.hasStagedChanges())
            std.fmt.allocPrint(arena, "Folders [sandbox: {s}] (staged)", .{clean_sandbox}) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(arena, "Folders [sandbox: {s}]", .{clean_sandbox}) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, 1, title, inner_w, fg, bg, true);
        if (content_top >= content_bottom) return;
        const visible = @min(rows, total - start);
        for (0..visible) |offset| {
            const index = start + offset;
            const selected = index == dialog.selected;
            const row: u16 = content_top + @as(u16, @intCast(offset));
            try drawMountRow(win, arena, dialog, index, row, inner_x, inner_w, selected, fg, bg);
        }
        if (has_status) {
            const status_row: u16 = win.height - 3;
            if (dialog.inlineError()) |text| {
                const clean = try cleanField(arena, text);
                _ = drawCleanText(win, inner_x, status_row, clean, inner_w, theme.danger, bg, true);
            } else if (dialog.notice()) |text| {
                const clean = try cleanField(arena, text);
                _ = drawCleanText(win, inner_x, status_row, clean, inner_w, theme.warning, bg, false);
            }
        }
        if (has_footer) {
            const footer_row: u16 = win.height - 2;
            _ = drawCleanText(
                win,
                inner_x,
                footer_row,
                "j/k PgUp/PgDn move  a add  e edit  r toggle RO/RW  d remove  Esc close",
                inner_w,
                theme.text_secondary,
                bg,
                false,
            );
        }
    }

    fn drawAddForm(
        self: *FoldersDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *FoldersDialog,
        inner_x: u16,
        inner_w: u16,
        bg: tui.tokens.Rgb,
    ) Error!void {
        _ = self;
        const theme = tui.tokens.activeTheme();
        const fg = theme.text_primary;
        _ = drawCleanText(win, inner_x, 1, if (dialog.layer == .edit_form) "Edit Mount" else "Add Mount", inner_w, fg, bg, true);
        var row: u16 = 2;
        const clean_host = try cleanField(arena, dialog.form.host());
        const host_line = std.fmt.allocPrint(arena, "{s}Host path: {s}", .{
            if (dialog.form.field == .host_path) "> " else "  ",
            clean_host,
        }) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, row, host_line, inner_w, fg, bg, dialog.form.field == .host_path);
        row += 1;
        if (row >= win.height - 1) return;
        const clean_target = try cleanField(arena, dialog.form.target());
        const target_line = std.fmt.allocPrint(arena, "{s}Target path (optional): {s}", .{
            if (dialog.form.field == .target_path) "> " else "  ",
            clean_target,
        }) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, row, target_line, inner_w, fg, bg, dialog.form.field == .target_path);
        row += 1;
        if (row >= win.height - 1) return;
        const ro_line = std.fmt.allocPrint(arena, "{s}[{s}] read only (:ro)", .{
            if (dialog.form.field == .read_only) "> " else "  ",
            if (dialog.form.read_only) "x" else " ",
        }) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, row, ro_line, inner_w, fg, bg, dialog.form.field == .read_only);
        if (win.height >= 6) {
            const footer_row: u16 = win.height - 2;
            if (win.height >= 7) {
                const status_row: u16 = win.height - 3;
                if (dialog.inlineError()) |text| {
                    const clean = try cleanField(arena, text);
                    _ = drawCleanText(win, inner_x, status_row, clean, inner_w, theme.danger, bg, true);
                }
            }
            _ = drawCleanText(
                win,
                inner_x,
                footer_row,
                "Tab next field  Space toggle :ro  Enter submit  Esc cancel",
                inner_w,
                theme.text_secondary,
                bg,
                false,
            );
        }
    }

    fn drawConfirm(
        self: *FoldersDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *FoldersDialog,
        inner_x: u16,
        inner_w: u16,
        bg: tui.tokens.Rgb,
    ) Error!void {
        _ = self;
        const theme = tui.tokens.activeTheme();
        const danger = theme.danger;
        _ = drawCleanText(win, inner_x, 1, "Confirm Sandbox Recreation", inner_w, danger, bg, true);
        var row: u16 = 2;
        if (row < win.height - 1) {
            _ = drawCleanText(win, inner_x, row, "Lost: ephemeral container state, current agent session, any active VM console PTY", inner_w, theme.text_primary, bg, false);
            row += 1;
        }
        if (row < win.height - 1) {
            _ = drawCleanText(win, inner_x, row, "Lost: static sandbox secrets are deleted by sbx env rm", inner_w, danger, bg, false);
            row += 1;
        }
        if (row < win.height - 1) {
            _ = drawCleanText(win, inner_x, row, "Preserved: host files, # perithek-template header, other ./sbxenv.yaml sections", inner_w, theme.text_secondary, bg, false);
            row += 1;
        }
        if (row < win.height - 1) {
            _ = drawCleanText(win, inner_x, row, "Preserved: command secrets in ./sbxenv.yaml re-provision", inner_w, theme.text_secondary, bg, false);
            row += 1;
        }

        const has_footer = win.height >= 6;
        const has_status = win.height >= 7;
        const list_top: u16 = 6;
        const list_bottom: u16 = if (has_status) win.height - 3 else if (has_footer) win.height - 2 else win.height - 1;
        const list_rows: usize = if (list_bottom > list_top) list_bottom - list_top else 0;
        dialog.visible_rows = if (list_rows > 0) list_rows else 1;
        if (list_rows > 0 and dialog.totalRows() > 0) {
            const total = dialog.totalRows();
            const start = scrollStart(dialog.selected, total, list_rows);
            const visible = @min(list_rows, total - start);
            for (0..visible) |offset| {
                const index = start + offset;
                const mount_row: u16 = list_top + @as(u16, @intCast(offset));
                try drawMountRow(
                    win,
                    arena,
                    dialog,
                    index,
                    mount_row,
                    inner_x,
                    inner_w,
                    index == dialog.selected,
                    theme.text_primary,
                    bg,
                );
            }
        }

        if (has_status) {
            const status_row: u16 = win.height - 3;
            if (dialog.inlineError()) |text| {
                const clean = try cleanField(arena, text);
                _ = drawCleanText(win, inner_x, status_row, clean, inner_w, danger, bg, true);
            } else if (dialog.notice()) |text| {
                const clean = try cleanField(arena, text);
                _ = drawCleanText(win, inner_x, status_row, clean, inner_w, theme.warning, bg, false);
            }
        }
        if (has_footer) {
            _ = drawCleanText(win, inner_x, win.height - 2, "j/k PgUp/PgDn move  a/e/r/d stage  Enter/y confirm   Esc/n cancel", inner_w, danger, bg, true);
        }
    }

    fn drawRecreating(
        self: *FoldersDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *const FoldersDialog,
        inner_x: u16,
        inner_w: u16,
        bg: tui.tokens.Rgb,
    ) Error!void {
        _ = self;
        const theme = tui.tokens.activeTheme();
        _ = drawCleanText(win, inner_x, 1, "Recreating Sandbox (non-dismissible)", inner_w, theme.warning, bg, true);
        const current = dialog.recreate_state.nextStep();
        const last_done = dialog.recreate_state.last_completed_step;
        var row: u16 = 2;
        const steps = [_]recreate.Step{
            .step_1_close_vm,
            .step_2_detach_agent,
            .step_3_remove_environment,
            .step_4_write_local,
            .step_5_launch_agent,
            .step_6_resync,
        };
        for (steps) |step| {
            if (row >= win.height - 1) break;
            const done = if (last_done) |completed| completed.number() >= step.number() else false;
            const active = if (current) |next| next == step else false;
            const marker: []const u8 = if (done) "[x]" else if (active) "[>]" else "[ ]";
            const line = if (active)
                std.fmt.allocPrint(arena, "{s} {s}  {s}", .{ marker, step.label(), tui.loader.glyphForFrame(dialog.spinner_frame) }) catch return error.OutOfMemory
            else
                std.fmt.allocPrint(arena, "{s} {s}", .{ marker, step.label() }) catch return error.OutOfMemory;
            const color = if (active) theme.warning else theme.text_primary;
            _ = drawCleanText(win, inner_x, row, line, inner_w, color, bg, active);
            row += 1;
        }
        if (win.height >= 6) {
            _ = drawCleanText(win, inner_x, win.height - 2, "Esc and shortcuts are disabled while recreation is running", inner_w, theme.text_secondary, bg, false);
        }
    }

    fn drawRecovery(
        self: *FoldersDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *const FoldersDialog,
        inner_x: u16,
        inner_w: u16,
        bg: tui.tokens.Rgb,
    ) Error!void {
        _ = self;
        const theme = tui.tokens.activeTheme();
        const danger = theme.danger;
        _ = drawCleanText(win, inner_x, 1, "Recreation Failed", inner_w, danger, bg, true);
        var row: u16 = 2;
        if (row < win.height - 1) {
            const failed_label = if (dialog.recreate_state.failed_step) |step| step.label() else "recreation step";
            const detail = try cleanField(arena, dialog.recreate_state.error_text orelse "recreation failed");
            const line = std.fmt.allocPrint(arena, "{s}: {s}", .{ failed_label, detail }) catch return error.OutOfMemory;
            _ = drawCleanText(win, inner_x, row, line, inner_w, theme.text_primary, bg, false);
            row += 1;
        }
        if (row < win.height - 1) {
            _ = drawCleanText(win, inner_x, row, "Retry (r)   Exit (q)", inner_w, danger, bg, true);
        }
        if (win.height >= 6) {
            _ = drawCleanText(win, inner_x, win.height - 2, "Esc is disabled; only Retry (r) or Exit (q) is accepted", inner_w, theme.text_secondary, bg, false);
        }
    }
};

/// Session provider options captured by the composition root.
pub const SessionFoldersOptions = struct {
    io: std.Io,
    local_path: []const u8 = "./sbxenv.yaml",
    templates_dir: ?[]const u8 = null,
};

/// Session-scoped controller wiring the Folders dialog into `tui.session`.
/// Shares the host recreation flow with the WYSIWYG editor modal.
/// @implements(FLD-IN-001#682a61d9)
pub const SessionFoldersDialog = struct {
    io: std.Io,
    local_path_buf: [512]u8 = @splat(0),
    local_path_len: usize = 0,
    templates_dir_buf: [max_path_bytes]u8 = @splat(0),
    templates_dir_len: usize = 0,
    has_templates_dir: bool = false,
    allocator: ?std.mem.Allocator = null,
    dialog: ?FoldersDialog = null,
    renderer: ?FoldersDialogRenderer = null,

    pub fn init(options: SessionFoldersOptions) SessionFoldersDialog {
        var self = SessionFoldersDialog{ .io = options.io };
        const local_path = if (options.local_path.len > 0 and options.local_path.len <= self.local_path_buf.len)
            options.local_path
        else
            "./sbxenv.yaml";
        @memcpy(self.local_path_buf[0..local_path.len], local_path);
        self.local_path_len = local_path.len;
        if (options.templates_dir) |tdir| {
            if (tdir.len <= self.templates_dir_buf.len) {
                @memcpy(self.templates_dir_buf[0..tdir.len], tdir);
                self.templates_dir_len = tdir.len;
                self.has_templates_dir = true;
            }
        }
        return self;
    }

    pub fn deinit(self: *SessionFoldersDialog) void {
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

    fn localPath(self: *const SessionFoldersDialog) []const u8 {
        return self.local_path_buf[0..self.local_path_len];
    }

    fn templatesDir(self: *const SessionFoldersDialog) ?[]const u8 {
        if (!self.has_templates_dir) return null;
        return self.templates_dir_buf[0..self.templates_dir_len];
    }

    fn allocatorFor(self: *SessionFoldersDialog, host: *tui.session.DialogHost) std.mem.Allocator {
        if (self.allocator == null) self.allocator = host.allocator;
        return host.allocator;
    }

    fn ensureDialog(self: *SessionFoldersDialog, host: *tui.session.DialogHost) Error!void {
        const alloc = self.allocatorFor(host);
        if (self.dialog) |*existing| {
            if (!std.mem.eql(u8, existing.sandbox_name, host.sandbox_name)) {
                existing.deinit();
                self.dialog = null;
            }
        }
        if (self.dialog == null) {
            const local_path = if (host.local_sbxenv_path.len > 0) host.local_sbxenv_path else self.localPath();
            const templates_dir = host.templates_dir orelse self.templatesDir();
            self.dialog = try FoldersDialog.init(alloc, self.io, host.sandbox_name, .{
                .local_path = local_path,
                .templates_dir = templates_dir,
            });
            if (self.renderer == null) self.renderer = FoldersDialogRenderer.init(alloc);
        }
    }

    fn updateCount(self: *SessionFoldersDialog, host: *tui.session.DialogHost) void {
        const dialog = if (self.dialog) |*d| d else return;
        const count: u32 = @intCast(@min(dialog.totalRows(), std.math.maxInt(u32)));
        var counts = host.menu_model.counts;
        counts.mount_count = count;
        host.menu_model.setCounts(counts);
    }

    fn open(self: *SessionFoldersDialog, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        if (kind != .folders) return;
        self.ensureDialog(host) catch return;
        if (self.dialog) |*dialog| {
            dialog.refresh() catch |log_err| security.log.warn("failed to refresh folders dialog", log_err);
            self.updateCount(host);
        }
    }

    fn close(self: *SessionFoldersDialog, kind: tui.focus.DialogKind) void {
        if (kind != .folders) return;
        if (self.dialog) |*dialog| dialog.close();
    }

    fn key(self: *SessionFoldersDialog, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, vkey: vaxis.Key) void {
        if (kind != .folders) return;
        self.ensureDialog(host) catch return;
        const mapped = mapKey(vkey) orelse return;
        if (self.dialog) |*dialog| {
            dialog.handleKey(mapped, .host_user_key, host) catch |log_err| security.log.warn("failed to handle folders dialog key", log_err);
            self.updateCount(host);
        }
    }

    fn paste(self: *SessionFoldersDialog, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, text: []const u8) void {
        if (kind != .folders) return;
        self.ensureDialog(host) catch return;
        if (self.dialog) |*dialog| {
            dialog.handlePaste(text, .host_user_key) catch |log_err| security.log.warn("failed to handle folders dialog paste", log_err);
        }
    }

    fn event(_: *SessionFoldersDialog, _: *tui.session.DialogHost, _: *const sandbox.backend.Event) void {}

    fn draw(self: *SessionFoldersDialog, host: *tui.session.DialogHost, win: vaxis.Window, kind: tui.focus.DialogKind) bool {
        if (kind != .folders) return false;
        self.ensureDialog(host) catch return false;
        if (self.renderer) |*renderer| {
            if (self.dialog) |*dialog| {
                dialog.spinner_frame = tui.loader.frameForMs(host.now_ms);
                if (dialog.layer == .recreating) host.dialog_busy = true;
                renderer.drawIntoWindow(win, dialog) catch |log_err| security.log.warn("failed to draw folders dialog", log_err);
                return true;
            }
        }
        return false;
    }

    fn layer(self: *SessionFoldersDialog, kind: tui.focus.DialogKind) tui.focus.DialogLayer {
        if (kind != .folders) return .root;
        const dialog = if (self.dialog) |*d| d else return .root;
        return switch (dialog.layer) {
            .root => .root,
            .add_form, .edit_form => .sub_form,
            .confirm_recreate => .confirm,
            .recreating => .recreating,
            .recovery_error => .recovery_error,
        };
    }

    fn escapeSublayer(self: *SessionFoldersDialog, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        _ = host;
        if (kind != .folders) return;
        if (self.dialog) |*dialog| dialog.cancelSublayer();
    }

    fn notice(self: *SessionFoldersDialog, host: *tui.session.DialogHost, note: tui.router.Notice) void {
        if (note.kind != .recreation_retry) return;
        if (note.dialog_kind) |kind| {
            if (kind != .folders) return;
        }
        self.ensureDialog(host) catch return;
        if (self.dialog) |*dialog| {
            dialog.beginRetry(host) catch |log_err| security.log.warn("failed to retry recreation", log_err);
            self.updateCount(host);
        }
    }

    fn tick(self: *SessionFoldersDialog, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        if (kind != .folders) return;
        const dialog = if (self.dialog) |*d| d else return;
        if (dialog.layer != .recreating) return;
        _ = dialog.stepRecreation(host) catch |log_err| security.log.warn("failed to advance recreation", log_err);
        self.updateCount(host);
    }

    /// Build the vtable hook handed to the composition root's provider composite.
    pub fn provider(self: *SessionFoldersDialog) tui.session.DialogProvider {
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
        const self: *SessionFoldersDialog = @ptrCast(@alignCast(ctx.?));
        self.open(host, kind);
    }
    fn closeVtable(ctx: ?*anyopaque, kind: tui.focus.DialogKind) void {
        const self: *SessionFoldersDialog = @ptrCast(@alignCast(ctx.?));
        self.close(kind);
    }
    fn keyVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, vkey: vaxis.Key) void {
        const self: *SessionFoldersDialog = @ptrCast(@alignCast(ctx.?));
        self.key(host, kind, vkey);
    }
    fn pasteVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, text: []const u8) void {
        const self: *SessionFoldersDialog = @ptrCast(@alignCast(ctx.?));
        self.paste(host, kind, text);
    }
    fn eventVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, ev: *const sandbox.backend.Event) void {
        const self: *SessionFoldersDialog = @ptrCast(@alignCast(ctx.?));
        self.event(host, ev);
    }
    fn drawVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, win: vaxis.Window, kind: tui.focus.DialogKind) bool {
        const self: *SessionFoldersDialog = @ptrCast(@alignCast(ctx.?));
        return self.draw(host, win, kind);
    }
    fn layerVtable(ctx: ?*anyopaque, kind: tui.focus.DialogKind) tui.focus.DialogLayer {
        const self: *SessionFoldersDialog = @ptrCast(@alignCast(ctx.?));
        return self.layer(kind);
    }
    fn escapeVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        const self: *SessionFoldersDialog = @ptrCast(@alignCast(ctx.?));
        self.escapeSublayer(host, kind);
    }
    fn noticeVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, note: tui.router.Notice) void {
        const self: *SessionFoldersDialog = @ptrCast(@alignCast(ctx.?));
        self.notice(host, note);
    }
    fn tickVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost) void {
        const self: *SessionFoldersDialog = @ptrCast(@alignCast(ctx.?));
        const kind = if (host.router.focus.dialog) |dlg| dlg.kind else return;
        self.tick(host, kind);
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
        if (vkey.codepoint >= 'a' and vkey.codepoint <= 'z') {
            return std.ascii.toUpper(@intCast(vkey.codepoint));
        }
    }
    if (vkey.codepoint >= 0x20 and vkey.codepoint < 0x7f) return @intCast(vkey.codepoint);
    return null;
}

fn mapKey(vkey: vaxis.Key) ?Key {
    if (vkey.codepoint == vaxis.Key.up) return .up;
    if (vkey.codepoint == vaxis.Key.down) return .down;
    if (vkey.codepoint == vaxis.Key.page_up) return .page_up;
    if (vkey.codepoint == vaxis.Key.page_down) return .page_down;
    if (vkey.codepoint == vaxis.Key.tab) return if (vkey.mods.shift) .shift_tab else .tab;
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
const expectError = std.testing.expectError;
const expectEqualStrings = std.testing.expectEqualStrings;

fn testAbsPath(tmp: *std.testing.TmpDir, allocator: std.mem.Allocator, sub: []const u8) ![]u8 {
    var buf: [max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(std.testing.io, &buf);
    if (sub.len == 0) return allocator.dupe(u8, buf[0..n]);
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ buf[0..n], sub });
}

fn readFile(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
}

fn sleepMs(ms: u64) void {
    var req = std.posix.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * std.time.ns_per_ms),
    };
    _ = std.c.nanosleep(&req, null);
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

fn screenText(allocator: std.mem.Allocator, screen: *vaxis.Screen) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (0..screen.height) |row| {
        for (0..screen.width) |col| {
            const cell = screen.readCell(@intCast(col), @intCast(row)).?;
            try out.appendSlice(allocator, cell.char.grapheme);
        }
        try out.append(allocator, '\n');
    }
    return out.toOwnedSlice(allocator);
}

fn screenRowContaining(allocator: std.mem.Allocator, screen: *vaxis.Screen, needle: []const u8) !?u16 {
    var row_buf: std.ArrayList(u8) = .empty;
    defer row_buf.deinit(allocator);
    for (0..screen.height) |row| {
        row_buf.clearRetainingCapacity();
        var col: u16 = 0;
        while (col < screen.width) : (col += 1) {
            const cell = screen.readCell(col, @intCast(row)).?;
            if (cell.char.grapheme.len > 0) try row_buf.appendSlice(allocator, cell.char.grapheme);
            if (cell.char.width == 2) col += 1;
        }
        if (std.mem.indexOf(u8, row_buf.items, needle) != null) return @intCast(row);
    }
    return null;
}

fn screenRowHasStyledAscii(screen: *vaxis.Screen, row: u16, needle: []const u8, fg: tui.tokens.Rgb) bool {
    if (needle.len == 0 or needle.len > screen.width) return false;
    var start_col: u16 = 0;
    while (start_col + needle.len <= screen.width) : (start_col += 1) {
        var matched = true;
        for (needle, 0..) |byte, i| {
            const cell = screen.readCell(start_col + @as(u16, @intCast(i)), row) orelse {
                matched = false;
                break;
            };
            if (cell.char.width != 1 or cell.char.grapheme.len != 1 or cell.char.grapheme[0] != byte or
                !cell.style.fg.eql(fg.toVaxis()))
            {
                matched = false;
                break;
            }
        }
        if (matched) return true;
    }
    return false;
}

const TestSpawner = struct {
    const Record = struct {
        kind: terminal.manager.PtyKind = .agent,
        argc: usize = 0,
        argv: [24][256]u8 = @splat(@splat(0)),
        argv_len: [24]usize = @splat(0),
    };
    records: [8]Record = @splat(Record{}),
    count: usize = 0,
    fail_next_spawn: bool = false,

    fn spawn(ctx: ?*anyopaque, allocator: std.mem.Allocator, request: terminal.manager.SpawnRequest) terminal.manager.Error!*terminal.pty.PtyHandle {
        const self: *TestSpawner = @ptrCast(@alignCast(ctx.?));
        if (self.fail_next_spawn) {
            self.fail_next_spawn = false;
            return error.ForkFailed;
        }
        if (self.count >= self.records.len) return error.InvalidArgument;
        const rec = &self.records[self.count];
        rec.* = .{ .kind = request.kind };
        rec.argc = @min(request.argv.len, rec.argv.len);
        for (request.argv[0..rec.argc], 0..) |item, i| {
            const n = @min(item.len, rec.argv[i].len);
            @memcpy(rec.argv[i][0..n], item[0..n]);
            rec.argv_len[i] = n;
        }
        const handle = try terminal.pty.PtyHandle.initFakeWithSize(allocator, null, request.rows, request.cols);
        self.count += 1;
        return handle;
    }

    fn lastOf(self: *const TestSpawner, kind: terminal.manager.PtyKind) *const Record {
        var index = self.count;
        while (index > 0) {
            index -= 1;
            if (self.records[index].kind == kind) return &self.records[index];
        }
        unreachable;
    }

    fn countKind(self: *const TestSpawner, kind: terminal.manager.PtyKind) usize {
        var count: usize = 0;
        for (self.records[0..self.count]) |rec| {
            if (rec.kind == kind) count += 1;
        }
        return count;
    }

    fn arg(record: *const Record, index: usize) []const u8 {
        return record.argv[index][0..record.argv_len[index]];
    }
};

const GatedBackend = struct {
    inner: sandbox.backend.SbxBackend,
    shutdown: std.atomic.Value(bool) = .init(false),

    fn backend(self: *GatedBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn from(ctx: ?*anyopaque) *GatedBackend {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn listSandboxes(ctx: ?*anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.SandboxInfo) {
        return from(ctx).inner.listSandboxes(allocator);
    }
    fn loadNetworkLog(ctx: ?*anyopaque, allocator: std.mem.Allocator, sbx: []const u8) sandbox.backend.Outcome([]sandbox.backend.NetworkLogEntry) {
        return from(ctx).inner.loadNetworkLog(allocator, sbx);
    }
    fn listPolicies(ctx: ?*anyopaque, allocator: std.mem.Allocator, sbx: []const u8) sandbox.backend.Outcome([]sandbox.backend.PolicyRule) {
        return from(ctx).inner.listPolicies(allocator, sbx);
    }
    fn listApprovals(ctx: ?*anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.ApprovalRequest) {
        return from(ctx).inner.listApprovals(allocator);
    }
    fn respondApproval(ctx: ?*anyopaque, allocator: std.mem.Allocator, id: []const u8, opt: []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).inner.respondApproval(allocator, id, opt);
    }
    fn listSecrets(ctx: ?*anyopaque, allocator: std.mem.Allocator, sbx: []const u8) sandbox.backend.Outcome([]sandbox.backend.SecretEntry) {
        return from(ctx).inner.listSecrets(allocator, sbx);
    }
    fn setSecret(ctx: ?*anyopaque, allocator: std.mem.Allocator, service: []const u8, options: sandbox.backend.SetSecretOptions, secret: ?*security.secret_buf.DefaultSecretBuffer) sandbox.backend.Outcome(void) {
        return from(ctx).inner.setSecret(allocator, service, options, secret);
    }
    fn removeSecret(ctx: ?*anyopaque, allocator: std.mem.Allocator, service: []const u8, sbx: []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).inner.removeSecret(allocator, service, sbx);
    }
    fn allowNetwork(ctx: ?*anyopaque, allocator: std.mem.Allocator, sbx: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).inner.allowNetwork(allocator, sbx, host);
    }
    fn denyNetwork(ctx: ?*anyopaque, allocator: std.mem.Allocator, sbx: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).inner.denyNetwork(allocator, sbx, host);
    }
    fn removeNetworkRule(ctx: ?*anyopaque, allocator: std.mem.Allocator, sbx: []const u8, selector: sandbox.backend.RemoveRuleSelector) sandbox.backend.Outcome(void) {
        return from(ctx).inner.removeNetworkRule(allocator, sbx, selector);
    }
    fn removeEnvironment(ctx: ?*anyopaque, allocator: std.mem.Allocator, paths: []const []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).inner.removeEnvironment(allocator, paths);
    }
    fn removeEnvironmentNamed(ctx: ?*anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, name: ?[]const u8) sandbox.backend.Outcome(void) {
        return from(ctx).inner.removeEnvironmentNamed(allocator, paths, name);
    }
    fn runEnvironment(ctx: ?*anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, args: []const []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).inner.runEnvironment(allocator, paths, args);
    }
    fn runEnvironmentNamed(ctx: ?*anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, args: []const []const u8, name: ?[]const u8) sandbox.backend.Outcome(void) {
        return from(ctx).inner.runEnvironmentNamed(allocator, paths, args, name);
    }
    fn execEnvironment(ctx: ?*anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, command: []const []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).inner.execEnvironment(allocator, paths, command);
    }
    fn streamEvents(_: ?*anyopaque, _: std.mem.Allocator, _: sandbox.backend.EventCallback) sandbox.backend.Outcome(void) {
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
        .removeEnvironmentNamed = removeEnvironmentNamed,
        .runEnvironmentNamed = runEnvironmentNamed,
    };
};

const Rig = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    fake: sandbox.fake_backend.FakeSbxBackend,
    gated: GatedBackend,
    spawner: TestSpawner = .{},
    manager: terminal.manager.Manager = undefined,
    worker: *sandbox.events.EventWorker = undefined,
    osc: tui.osc2.Osc2Controller = undefined,
    overlay_state: tui.session.OverlayState = undefined,
    router: tui.router.Router = undefined,
    bar: tui.status_bar.StatusBarState = .{},
    host: tui.session.DialogHost = undefined,

    fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        fixtures: sandbox.fake_backend.Fixtures,
        context: terminal.manager.Context,
    ) !*Rig {
        const rig = try allocator.create(Rig);
        errdefer allocator.destroy(rig);
        rig.* = .{
            .allocator = allocator,
            .io = io,
            .fake = sandbox.fake_backend.FakeSbxBackend.init(fixtures),
            .gated = undefined,
        };
        rig.gated = .{ .inner = rig.fake.asBackend() };
        rig.manager = terminal.manager.Manager.init(allocator, .{
            .context = context,
            .rows = 24,
            .cols = 80,
            .spawner = .{ .ctx = &rig.spawner, .spawnFn = TestSpawner.spawn },
            .stderr_fd = null,
        });
        try rig.manager.startup();
        rig.worker = sandbox.events.EventWorker.start(allocator, rig.gated.backend(), .{
            .sandbox_name = "claude-demo",
            .io = io,
            .stream_mode = .backend_vtable,
            .initial_backoff_ms = 10,
            .max_backoff_ms = 20,
        }) catch |err| {
            rig.manager.deinit();
            return err;
        };
        rig.osc = tui.osc2.Osc2Controller.init(allocator, .{
            .agent = "claude",
            .sandbox = "claude-demo",
        }) catch |err| {
            rig.gated.shutdown.store(true, .release);
            rig.worker.deinit();
            rig.manager.deinit();
            return err;
        };
        rig.overlay_state = .{
            .worker = rig.worker,
            .osc2_ctl = &rig.osc,
            .provider = null,
            .dialog_host = null,
        };
        rig.router = tui.router.Router.init(allocator, .{
            .terminal = tui.router.TerminalPort.fromManager(&rig.manager),
            .overlay = rig.overlay_state.sink(),
        }) catch |err| {
            rig.osc.deinit();
            rig.gated.shutdown.store(true, .release);
            rig.worker.deinit();
            rig.manager.deinit();
            return err;
        };
        rig.bar = .{ .sandbox_name = "claude-demo", .agent_name = "claude" };
        rig.host = .{
            .allocator = allocator,
            .backend = rig.gated.backend(),
            .worker = rig.worker,
            .sandbox_name = "claude-demo",
            .status_bar = &rig.bar,
            .osc2 = &rig.osc,
            .menu_model = &rig.router.menu_model,
            .router = &rig.router,
            .manager = &rig.manager,
            .env_paths = &.{ "template.yaml", "./sbxenv.yaml" },
            .cli_name = null,
            .sbxenv_name = "claude-demo",
            .local_sbxenv_path = "./sbxenv.yaml",
            .templates_dir = null,
        };
        rig.overlay_state.dialog_host = &rig.host;
        return rig;
    }

    fn deinit(self: *Rig) void {
        self.router.deinit();
        self.osc.deinit();
        self.gated.shutdown.store(true, .release);
        self.worker.deinit();
        if (self.manager.vm) |handle| {
            _ = handle.terminate();
            handle.deinit();
            self.manager.vm = null;
        }
        self.manager.deinit();
        self.allocator.destroy(self);
    }
};

fn defaultRig(allocator: std.mem.Allocator, fixtures: sandbox.fake_backend.Fixtures) !*Rig {
    return Rig.init(allocator, std.testing.io, fixtures, .{
        .env_paths = &.{ "template.yaml", "./sbxenv.yaml" },
        .agent = "claude",
        .workdir_basename = "demo",
    });
}

fn typeText(dialog: *FoldersDialog, host: *tui.session.DialogHost, text: []const u8) !void {
    for (text) |ch| {
        try dialog.handleKey(.{ .char = ch }, .host_user_key, host);
    }
}

fn waitForResyncAdvance(worker: *sandbox.events.EventWorker, previous_generation: u64) bool {
    var waited: usize = 0;
    while (waited < 3000) : (waited += 5) {
        if (worker.summary().resync_generation > previous_generation) return true;
        sleepMs(5);
    }
    return false;
}

test "FLD-REC-001.S2 I4 I2 I3 confirmation cancel keeps mounts, file, backend and both PTYs intact" {
    // @test(FLD-REC-001.S2#79ad1562)
    // @test(FLD-REC-001.I4#307404c8)
    // @test(FLD-REC-001.I2#f106cd30)
    // @test(FLD-REC-001.I3#8ec9cf15)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const local_dir = try testAbsPath(&tmp, allocator, "local-mount");
    defer allocator.free(local_dir);
    try tmp.dir.createDirPath(std.testing.io, "local-mount");
    const original = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\sandboxOptions:
        \\  writableEnvFiles: false
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\
    , .{local_dir});
    defer allocator.free(original);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });

    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    rig.host.env_paths = &.{local_path};
    rig.host.sbxenv_name = "claude-demo";
    try rig.manager.guestShortcut();
    try expect(rig.manager.hasVm());
    const old_agent_gen = rig.manager.agentGeneration();

    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.refresh();
    try expectEqual(@as(usize, 1), dialog.local_mounts.len);
    try expectEqual(@as(usize, 2), dialog.totalRows());

    // Select the local mount and request removal.
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, &rig.host);
    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, &rig.host);
    try expectEqual(Layer.confirm_recreate, dialog.layer);
    try expect(dialog.pending_mounts != null);
    try expectEqual(@as(usize, 0), dialog.pending_mounts.?.len);

    var renderer = FoldersDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try expectEqual(tui.tokens.danger_color.toVaxis(), screen.readCell(0, 0).?.style.fg);
    try expectEqualStrings("\u{256D}", screen.readCell(0, 0).?.char.grapheme);
    try expectEqualStrings("\u{256E}", screen.readCell(119, 0).?.char.grapheme);
    try expectEqualStrings("\u{2570}", screen.readCell(0, 19).?.char.grapheme);
    try expectEqualStrings("\u{256F}", screen.readCell(119, 19).?.char.grapheme);
    try expectEqualStrings(" ", screen.readCell(1, 1).?.char.grapheme);
    const text = try screenText(allocator, &screen);
    defer allocator.free(text);
    try expect(std.mem.indexOf(u8, text, "ephemeral container state") != null);
    try expect(std.mem.indexOf(u8, text, "current agent session") != null);
    try expect(std.mem.indexOf(u8, text, "VM console PTY") != null);
    try expect(std.mem.indexOf(u8, text, "static sandbox secrets") != null);
    try expect(std.mem.indexOf(u8, text, "command secrets") != null);
    try expect(std.mem.indexOf(u8, text, "re-provision") != null);
    try expect(std.mem.indexOf(u8, text, "Enter/y confirm") != null);
    try expect(std.mem.indexOf(u8, text, "Esc/n cancel") != null);

    const vm_before = rig.manager.vmHandle().?;
    const agent_before = rig.manager.agentHandle().?;
    try dialog.handleKey(.escape, .host_user_key, &rig.host);
    try expectEqual(Layer.root, dialog.layer);
    try expect(dialog.pending_mounts == null);
    try expectEqual(@as(usize, 1), dialog.local_mounts.len);
    try expectEqual(@as(usize, 0), rig.fake.environment_removals);
    try expectEqual(@as(usize, 0), rig.fake.secret_removals);
    try expectEqual(@as(usize, 0), rig.fake.secret_lists);
    try expectEqual(@as(u64, old_agent_gen), rig.manager.agentGeneration());
    try expect(rig.manager.hasVm());
    try expect(rig.manager.hasAgent());
    try expect(vm_before == rig.manager.vmHandle().?);
    try expect(agent_before == rig.manager.agentHandle().?);
    const after = try readFile(allocator, local_path);
    defer allocator.free(after);
    try expectEqualStrings(original, after);
}

test "FLD-REC-001.I1 Folders dialog displays primary/inherited/local mounts and refuses locked rows" {
    // @test(FLD-REC-001.I1#22e1bafe)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const local_dir = try testAbsPath(&tmp, allocator, "local-mount");
    defer allocator.free(local_dir);
    const inherited_dir = try testAbsPath(&tmp, allocator, "inherited-mount");
    defer allocator.free(inherited_dir);
    try tmp.dir.createDirPath(std.testing.io, "local-mount");
    try tmp.dir.createDirPath(std.testing.io, "inherited-mount");
    const template_yaml = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\
    , .{inherited_dir});
    defer allocator.free(template_yaml);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/team.yaml", .data = template_yaml });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const local_yaml = try std.fmt.allocPrint(allocator,
        \\# perithek-template: team.yaml
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    target: /workspace/local
        \\    readOnly: false
        \\
    , .{local_dir});
    defer allocator.free(local_yaml);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = local_yaml });

    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    rig.host.templates_dir = templates_dir;
    rig.host.sandbox_name = "claude-demo";

    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{
        .local_path = local_path,
        .templates_dir = templates_dir,
    });
    defer dialog.deinit();
    try dialog.refresh();
    try expectEqual(@as(usize, 1), dialog.local_mounts.len);
    try expectEqual(@as(usize, 1), dialog.inherited_mounts.len);
    try expectEqual(@as(usize, 3), dialog.totalRows());
    try expectEqualStrings(".", dialog.primary_workspace.?);
    try expectEqualStrings(inherited_dir, dialog.inherited_mounts[0].path);
    try expect(dialog.inherited_mounts[0].read_only);
    try expectEqualStrings(local_dir, dialog.local_mounts[0].path);
    try expectEqualStrings("/workspace/local", dialog.local_mounts[0].target.?);
    try expect(!dialog.local_mounts[0].read_only);

    var renderer = FoldersDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 180, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const text = try screenText(allocator, &screen);
    defer allocator.free(text);
    try expect(std.mem.indexOf(u8, text, "Workspace: .") != null);
    try expect(std.mem.indexOf(u8, text, "inherited-mount") != null);
    try expect(std.mem.indexOf(u8, text, "(inherited)") != null);
    try expect(std.mem.indexOf(u8, text, "RO (:ro)") != null);
    try expect(std.mem.indexOf(u8, text, "local-mount") != null);
    try expect(std.mem.indexOf(u8, text, "/workspace/local") != null);
    try expect(std.mem.indexOf(u8, text, "RW") != null);

    // Primary row refuses r/d inline.
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, &rig.host);
    try expectEqual(Layer.root, dialog.layer);
    try expect(std.mem.indexOf(u8, dialog.inlineError().?, "primary") != null);
    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, &rig.host);
    try expect(std.mem.indexOf(u8, dialog.inlineError().?, "primary") != null);

    // Inherited row refuses r/d inline.
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, &rig.host);
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, &rig.host);
    try expectEqual(Layer.root, dialog.layer);
    try expect(std.mem.indexOf(u8, dialog.inlineError().?, "inherited") != null);
    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, &rig.host);
    try expectEqual(Layer.root, dialog.layer);
    try expect(std.mem.indexOf(u8, dialog.inlineError().?, "inherited") != null);
    try expectEqual(@as(usize, 0), rig.fake.environment_removals);

    // Authz rejects non-host origins at the top of handleKey and handlePaste.
    try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.{ .char = 'a' }, .daemon_event, &rig.host));
    try expectEqual(Layer.root, dialog.layer);
    try expectError(error.ExplicitHostUserActionRequired, dialog.handlePaste("/tmp", .agent_pty_output));

    // Add form navigation: Tab fields, Space toggles RO default true, paste appends.
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &rig.host);
    try expectEqual(Layer.add_form, dialog.layer);
    try expect(dialog.form.read_only);
    try dialog.handleKey(.tab, .host_user_key, &rig.host);
    try expectEqual(AddField.target_path, dialog.form.field);
    try dialog.handleKey(.tab, .host_user_key, &rig.host);
    try expectEqual(AddField.read_only, dialog.form.field);
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, &rig.host);
    try expect(!dialog.form.read_only);
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, &rig.host);
    try expect(dialog.form.read_only);
    try dialog.handleKey(.tab, .host_user_key, &rig.host);
    try expectEqual(AddField.host_path, dialog.form.field);
    try dialog.handlePaste(local_dir, .host_user_key);
    try expectEqualStrings(local_dir, dialog.form.host());
}

test "FLD-REC-001.E1 I1 add form rejects invalid, absent, duplicate, bad target, and duplicate mount; Esc cancels" {
    // @test(FLD-REC-001.E1#d773eb01)
    // @test(FLD-REC-001.I1#22e1bafe)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const existing_dir = try testAbsPath(&tmp, allocator, "existing");
    defer allocator.free(existing_dir);
    const new_dir = try testAbsPath(&tmp, allocator, "new-mount");
    defer allocator.free(new_dir);
    try tmp.dir.createDirPath(std.testing.io, "existing");
    try tmp.dir.createDirPath(std.testing.io, "new-mount");
    const original = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\
    , .{existing_dir});
    defer allocator.free(original);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });

    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;

    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.refresh();

    // Invalid host path (leading hyphen / control rejected).
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &rig.host);
    try typeText(&dialog, &rig.host, "-bad");
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try expectEqual(Layer.add_form, dialog.layer);
    try expect(dialog.inlineError() != null);
    try dialog.handleKey(.escape, .host_user_key, &rig.host);
    try expectEqual(Layer.root, dialog.layer);

    // Absent host path rejected via realpath.
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &rig.host);
    try typeText(&dialog, &rig.host, "/definitely/missing/perithek-path");
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try expectEqual(Layer.add_form, dialog.layer);
    try expect(std.mem.indexOf(u8, dialog.inlineError().?, "exist") != null);

    // Duplicate existing mount rejected.
    try dialog.handleKey(.escape, .host_user_key, &rig.host);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &rig.host);
    try typeText(&dialog, &rig.host, existing_dir);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try expectEqual(Layer.add_form, dialog.layer);
    try expect(std.mem.indexOf(u8, dialog.inlineError().?, "duplicate") != null);

    // Invalid container target path rejected (SEC-INP-001.S3: .. segment).
    try dialog.handleKey(.escape, .host_user_key, &rig.host);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &rig.host);
    try typeText(&dialog, &rig.host, new_dir);
    try dialog.handleKey(.tab, .host_user_key, &rig.host);
    try typeText(&dialog, &rig.host, "/workspace/../etc");
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try expectEqual(Layer.add_form, dialog.layer);
    try expect(std.mem.indexOf(u8, dialog.inlineError().?, "target") != null);

    // Fix target and submit -> confirmation; cancel leaves file and mounts intact.
    try dialog.handleKey(.backspace, .host_user_key, &rig.host);
    while (dialog.form.target_len > 0) try dialog.handleKey(.backspace, .host_user_key, &rig.host);
    try typeText(&dialog, &rig.host, "/workspace/new");
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try expectEqual(Layer.confirm_recreate, dialog.layer);
    try expect(dialog.form.read_only); // read-only default
    try expectEqual(@as(usize, 2), dialog.pending_mounts.?.len);
    try expect(dialog.pending_mounts.?[1].read_only);
    try dialog.handleKey(.{ .char = 'n' }, .host_user_key, &rig.host);
    try expectEqual(Layer.root, dialog.layer);
    try expectEqual(@as(usize, 1), dialog.local_mounts.len);
    const after = try readFile(allocator, local_path);
    defer allocator.free(after);
    try expectEqualStrings(original, after);
    try expectEqual(@as(usize, 0), rig.fake.environment_removals);
}

test "FLD-REC-001.E1 writable mount enclosure checks merged command secrets, live sources, and RO->RW toggle" {
    // @test(FLD-REC-001.E1#d773eb01)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.yaml",
        .data =
        \\schemaVersion: 1
        \\agent: claude
        \\workspace: .
        \\secrets:
        \\  declared:
        \\    command: /usr/bin/true token
        \\    refresh: 30m
        \\
        ,
    });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const writable_dir = try testAbsPath(&tmp, allocator, "live-mount");
    defer allocator.free(writable_dir);
    try tmp.dir.createDirPath(std.testing.io, "live-mount");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "live-mount/secret-bin", .data = "#!/bin/sh\n" });
    const local_yaml = try std.fmt.allocPrint(allocator,
        \\# perithek-template: team.yaml
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\
    , .{writable_dir});
    defer allocator.free(local_yaml);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = local_yaml });

    const live_add_dir = try testAbsPath(&tmp, allocator, "live-add");
    defer allocator.free(live_add_dir);
    try tmp.dir.createDirPath(std.testing.io, "live-add");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "live-add/secret-bin", .data = "#!/bin/sh\n" });
    const live_source = try std.fmt.allocPrint(allocator, "{s}/secret-bin arg", .{writable_dir});
    defer allocator.free(live_source);
    const live_add_source = try std.fmt.allocPrint(allocator, "{s}/secret-bin arg", .{live_add_dir});
    defer allocator.free(live_add_source);
    const secrets_json = try std.fmt.allocPrint(
        allocator,
        "{{\"secrets\":[{{\"scope\":\"sandbox\",\"type\":\"service\",\"name\":\"livecmd\",\"kind\":\"command\",\"source\":\"{s}\",\"refresh\":\"30m\",\"secret\":\"(stored)\"}},{{\"scope\":\"sandbox\",\"type\":\"service\",\"name\":\"livecmd2\",\"kind\":\"command\",\"source\":\"{s}\",\"refresh\":\"30m\",\"secret\":\"(stored)\"}}],\"custom_secrets\":[],\"shadowed_services\":[],\"env_only_count\":0}}",
        .{ live_source, live_add_source },
    );
    defer allocator.free(secrets_json);
    const rig = try defaultRig(allocator, .{ .secrets_json = secrets_json });
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    rig.host.templates_dir = templates_dir;

    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{
        .local_path = local_path,
        .templates_dir = templates_dir,
    });
    defer dialog.deinit();
    try dialog.refresh();

    // Declared command secret outside writable mount allowed; /usr encloses /usr/bin/true -> reject when RW.
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &rig.host);
    try typeText(&dialog, &rig.host, "/usr");
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, &rig.host); // RO -> RW
    try expect(!dialog.form.read_only);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try expectEqual(Layer.add_form, dialog.layer);
    try expect(std.mem.indexOf(u8, dialog.inlineError().?, "command secret") != null);
    try expectEqual(@as(usize, 0), rig.fake.environment_removals);

    // Same path read-only is accepted.
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, &rig.host); // RW -> RO
    try expect(dialog.form.read_only);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try expectEqual(Layer.confirm_recreate, dialog.layer);
    try dialog.handleKey(.escape, .host_user_key, &rig.host);

    // Live backend command source inside live-add: RW add rejected.
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &rig.host);
    try typeText(&dialog, &rig.host, live_add_dir);
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, &rig.host);
    try expect(!dialog.form.read_only);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try expectEqual(Layer.add_form, dialog.layer);
    try expect(std.mem.indexOf(u8, dialog.inlineError().?, "command secret") != null);
    try dialog.handleKey(.escape, .host_user_key, &rig.host);

    // RO->RW toggle on existing local mount re-checks E1 and rejects.
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, &rig.host);
    try expectEqualStrings(writable_dir, dialog.local_mounts[0].path);
    try expect(dialog.local_mounts[0].read_only);
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, &rig.host);
    try expectEqual(Layer.root, dialog.layer);
    try expect(dialog.local_mounts[0].read_only);
    try expect(std.mem.indexOf(u8, dialog.inlineError().?, "command secret") != null);
    try expect(dialog.pending_mounts == null);
}

test "FLD-REC-001.E1 adversarial containment closes symlink, sibling-prefix, root, whitespace, and local-base bypasses" {
    // @test(FLD-REC-001.E1#d773eb01)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "ws");
    try tmp.dir.createDirPath(std.testing.io, "work");
    try tmp.dir.createDirPath(std.testing.io, "work2");
    try tmp.dir.createDirPath(std.testing.io, "sub/shared");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "ws/tool", .data = "#!/bin/sh\n" });
    try tmp.dir.setFilePermissions(std.testing.io, "ws/tool", std.Io.File.Permissions.fromMode(0o755), .{ .follow_symlinks = true });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "work2/tool", .data = "#!/bin/sh\n" });
    try tmp.dir.setFilePermissions(std.testing.io, "work2/tool", std.Io.File.Permissions.fromMode(0o755), .{ .follow_symlinks = true });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sub/shared/tool", .data = "#!/bin/sh\n" });
    try tmp.dir.setFilePermissions(std.testing.io, "sub/shared/tool", std.Io.File.Permissions.fromMode(0o755), .{ .follow_symlinks = true });
    try tmp.dir.symLink(std.testing.io, "ws", "mount_link", .{});
    try tmp.dir.symLink(std.testing.io, "ws/tool", "outside_tool", .{});
    const ws = try testAbsPath(&tmp, allocator, "ws");
    defer allocator.free(ws);
    const mount_link = try testAbsPath(&tmp, allocator, "mount_link");
    defer allocator.free(mount_link);
    const outside_tool = try testAbsPath(&tmp, allocator, "outside_tool");
    defer allocator.free(outside_tool);
    const work = try testAbsPath(&tmp, allocator, "work");
    defer allocator.free(work);
    const work2_tool = try testAbsPath(&tmp, allocator, "work2/tool");
    defer allocator.free(work2_tool);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);

    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer dialog.deinit();

    // 1. Symlinked mount directory encloses real executable.
    const yaml_symlink_mount = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\secrets:
        \\  declared:
        \\    command: {s}/tool arg
        \\    refresh: 30m
        \\
    , .{ mount_link, ws });
    defer allocator.free(yaml_symlink_mount);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = yaml_symlink_mount });
    try dialog.refresh();
    try expect(try dialog.writableMountEnclosesCommandSecret(&rig.host, mount_link));

    // 2. Symlinked command executable resolves into the writable mount.
    const yaml_symlink_exec = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\secrets:
        \\  declared:
        \\    command: {s} arg
        \\    refresh: 30m
        \\
    , .{ ws, outside_tool });
    defer allocator.free(yaml_symlink_exec);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = yaml_symlink_exec });
    try dialog.refresh();
    try expect(try dialog.writableMountEnclosesCommandSecret(&rig.host, ws));

    // 3. Sibling prefix /work does not enclose /work2/tool.
    const yaml_sibling = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\secrets:
        \\  declared:
        \\    command: {s} arg
        \\    refresh: 30m
        \\
    , .{ work, work2_tool });
    defer allocator.free(yaml_sibling);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = yaml_sibling });
    try dialog.refresh();
    try expect(!try dialog.writableMountEnclosesCommandSecret(&rig.host, work));

    // 4. Root mount "/" encloses any absolute command executable.
    const yaml_root = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: /
        \\    readOnly: false
        \\secrets:
        \\  declared:
        \\    command: {s}/tool arg
        \\    refresh: 30m
        \\
    , .{ws});
    defer allocator.free(yaml_root);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = yaml_root });
    try dialog.refresh();
    try expect(try dialog.writableMountEnclosesCommandSecret(&rig.host, "/"));

    // 5. Leading-whitespace command secret executable is still inspected.
    const yaml_whitespace = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\secrets:
        \\  declared:
        \\    command: "   {s}/tool arg"
        \\    refresh: 30m
        \\
    , .{ ws, ws });
    defer allocator.free(yaml_whitespace);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = yaml_whitespace });
    try dialog.refresh();
    try expect(try dialog.writableMountEnclosesCommandSecret(&rig.host, ws));

    // 6. Relative local mount resolves against dirname(local_path), not cwd.
    const sub_local_path = try testAbsPath(&tmp, allocator, "sub/sbxenv.yaml");
    defer allocator.free(sub_local_path);
    const sub_shared = try testAbsPath(&tmp, allocator, "sub/shared");
    defer allocator.free(sub_shared);
    const sub_tool = try testAbsPath(&tmp, allocator, "sub/shared/tool");
    defer allocator.free(sub_tool);
    const yaml_relative = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: shared
        \\    readOnly: true
        \\secrets:
        \\  declared:
        \\    command: {s} arg
        \\    refresh: 30m
        \\
    , .{sub_tool});
    defer allocator.free(yaml_relative);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sub/sbxenv.yaml", .data = yaml_relative });
    rig.host.local_sbxenv_path = sub_local_path;
    var sub_dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = sub_local_path });
    defer sub_dialog.deinit();
    try sub_dialog.refresh();
    try expect(try sub_dialog.writableMountEnclosesCommandSecret(&rig.host, "shared"));
    const normalized = try sub_dialog.normalizedExistingPath("shared");
    defer allocator.free(normalized);
    try expectEqualStrings(sub_shared, normalized);
}

test "FLD-REC-001.S1 I5 I6 I7 I8 hot recreation end to end resets focus to AGENT without exiting" {
    // @test(FLD-REC-001.S1#b7acea3f)
    // @test(FLD-REC-001.I5#f6e28d80)
    // @test(FLD-REC-001.I6#38d831ed)
    // @test(FLD-REC-001.I7#d51cac22)
    // @test(FLD-REC-001.I8#f2f9eda7)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const template_path = try std.fmt.allocPrint(allocator, "{s}/team.yaml", .{templates_dir});
    defer allocator.free(template_path);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.yaml",
        .data =
        \\schemaVersion: 1
        \\agent: claude
        \\workspace: .
        \\
        ,
    });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const original =
        \\# perithek-template: team.yaml
        \\schemaVersion: 1
        \\name: yaml-name
        \\agent: claude
        \\workspace: .
        \\kits:
        \\  - go
        \\sandboxOptions:
        \\  writableEnvFiles: false
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });
    const shared_dir = try testAbsPath(&tmp, allocator, "shared");
    defer allocator.free(shared_dir);
    try tmp.dir.createDirPath(std.testing.io, "shared");

    const env_paths = [_][]const u8{ template_path, local_path };
    const rig = try Rig.init(allocator, std.testing.io, .{}, .{
        .env_paths = &env_paths,
        .cli_name = "custom-name",
        .sbxenv_name = "yaml-name",
        .agent = "claude",
        .workdir_basename = "demo",
        .agent_args = &.{ "--resume", "--model", "x" },
    });
    defer rig.deinit();
    rig.host.sandbox_name = "custom-name";
    rig.host.env_paths = &env_paths;
    rig.host.cli_name = "custom-name";
    rig.host.sbxenv_name = "yaml-name";
    rig.host.local_sbxenv_path = local_path;
    rig.host.templates_dir = templates_dir;
    try rig.manager.guestShortcut();
    try expect(rig.manager.hasVm());
    try expect(rig.manager.hasAgent());
    const old_agent_gen = rig.manager.agentGeneration();
    try rig.router.openDialogForHost(.folders);
    const gen_before = rig.worker.summary().resync_generation;

    var dialog = try FoldersDialog.init(allocator, std.testing.io, "custom-name", .{
        .local_path = local_path,
        .templates_dir = templates_dir,
    });
    defer dialog.deinit();
    try dialog.refresh();
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &rig.host);
    try typeText(&dialog, &rig.host, shared_dir);
    try expect(dialog.form.read_only);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try expectEqual(Layer.confirm_recreate, dialog.layer);

    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try expectEqual(Layer.recreating, dialog.layer);
    try dialog.runRecreationToCompletion(&rig.host);
    try expectEqual(Layer.root, dialog.layer);
    try expect(dialog.recreate_state.isComplete());
    try expectEqualStrings("custom-name", rig.fake.lastEnvironmentName());
    try expectEqual(@as(usize, 1), rig.fake.environment_removals);
    try expectEqualStrings(template_path, rig.fake.lastEnvironmentPath(0).?);
    try expectEqualStrings(local_path, rig.fake.lastEnvironmentPath(1).?);
    try expect(!rig.manager.hasVm());
    try expect(rig.manager.hasAgent());
    try expectEqual(old_agent_gen + 1, rig.manager.agentGeneration());
    try expectEqual(tui.focus.Focus.agent, rig.router.currentFocus());
    try expectEqual(terminal.manager.Focus.agent, rig.manager.currentFocus());
    try expectEqual(@as(usize, 2), rig.spawner.countKind(.agent));
    const relaunch = rig.spawner.lastOf(.agent);
    try expectEqual(@as(usize, 7), relaunch.argc);
    try expectEqualStrings("sbx", TestSpawner.arg(relaunch, 0));
    try expectEqualStrings("env", TestSpawner.arg(relaunch, 1));
    try expectEqualStrings("run", TestSpawner.arg(relaunch, 2));
    try expectEqualStrings("--name", TestSpawner.arg(relaunch, 3));
    try expectEqualStrings("custom-name", TestSpawner.arg(relaunch, 4));
    try expectEqualStrings(template_path, TestSpawner.arg(relaunch, 5));
    try expectEqualStrings(local_path, TestSpawner.arg(relaunch, 6));
    for (0..relaunch.argc) |i| {
        try expect(!std.mem.eql(u8, TestSpawner.arg(relaunch, i), "--force"));
        try expect(!std.mem.eql(u8, TestSpawner.arg(relaunch, i), "--resume"));
        try expect(!std.mem.eql(u8, TestSpawner.arg(relaunch, i), "--"));
    }

    const written = try readFile(allocator, local_path);
    defer allocator.free(written);
    try expect(std.mem.startsWith(u8, written, "# perithek-template: team.yaml\n"));
    try expect(std.mem.indexOf(u8, written, shared_dir) != null);
    try expect(std.mem.indexOf(u8, written, "kits:") != null);
    try expect(std.mem.indexOf(u8, written, "writableEnvFiles: false") != null);
    try expectEqual(@as(usize, 1), dialog.local_mounts.len);
    try expect(dialog.local_mounts[0].read_only);
    try expect(waitForResyncAdvance(rig.worker, gen_before));
}

test "FLD-REC-001.E2 retry resumes failed steps idempotently and Exit (q) sets non-zero exit" {
    // @test(FLD-REC-001.E2#67917890)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const new_dir = try testAbsPath(&tmp, allocator, "new-mount");
    defer allocator.free(new_dir);
    try tmp.dir.createDirPath(std.testing.io, "new-mount");
    const original =
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\sandboxOptions:
        \\  writableEnvFiles: false
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });

    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    rig.host.env_paths = &.{local_path};

    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.refresh();
    try rig.router.openDialogForHost(.folders);

    // Step 3 env rm failure → recovery error modal; error sanitized; nothing after rm ran.
    rig.fake.remove_environment_failures_remaining = 1;
    rig.fake.fixtures.ls_json = "[]";
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &rig.host);
    try typeText(&dialog, &rig.host, new_dir);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try expectEqual(Layer.recreating, dialog.layer);
    try dialog.runRecreationToCompletion(&rig.host);
    try expectEqual(Layer.recovery_error, dialog.layer);
    try expectEqual(tui.focus.DialogLayer.recovery_error, rig.router.focus.dialog.?.layer);
    try expectEqual(recreate.Step.step_3_remove_environment, dialog.recreate_state.failed_step.?);
    try expectEqual(recreate.Step.step_2_detach_agent, dialog.recreate_state.last_completed_step.?);
    try expect(dialog.recreate_state.error_text != null);
    try expectEqual(@as(usize, 1), rig.fake.environment_removals);
    try expect(!rig.manager.hasVm());
    try expect(!rig.manager.hasAgent());
    const unchanged = try readFile(allocator, local_path);
    defer allocator.free(unchanged);
    try expectEqualStrings(original, unchanged);

    var renderer = FoldersDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 16, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try expectEqual(tui.tokens.danger_color.toVaxis(), screen.readCell(0, 0).?.style.fg);
    const recovery_text = try screenText(allocator, &screen);
    defer allocator.free(recovery_text);
    try expect(std.mem.indexOf(u8, recovery_text, "Retry (r)") != null);
    try expect(std.mem.indexOf(u8, recovery_text, "Exit (q)") != null);
    try expect(std.mem.indexOf(u8, recovery_text, "3. sbx env rm") != null);

    // Retry after already-removed sandbox: listSandboxes is empty so step 3 is skipped
    // and steps 4..6 complete idempotently.
    try dialog.beginRetry(&rig.host);
    try expectEqual(Layer.recreating, dialog.layer);
    try dialog.runRecreationToCompletion(&rig.host);
    try expectEqual(Layer.root, dialog.layer);
    try expect(dialog.recreate_state.isComplete());
    try expectEqual(tui.focus.Focus.agent, rig.router.currentFocus());
    try expectEqual(@as(usize, 1), rig.fake.environment_removals);
    try expect(rig.manager.hasAgent());
    const after_retry = try readFile(allocator, local_path);
    defer allocator.free(after_retry);
    try expect(std.mem.indexOf(u8, after_retry, new_dir) != null);

    // Step 4 write failure on a fresh attempt tracks failed step 4, then retry succeeds.
    try rig.router.openDialogForHost(.folders);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &rig.host);
    const another_dir = try testAbsPath(&tmp, allocator, "another-mount");
    defer allocator.free(another_dir);
    try tmp.dir.createDirPath(std.testing.io, "another-mount");
    try typeText(&dialog, &rig.host, another_dir);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    dialog.write_hooks = .{ .fault = .rename };
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try dialog.runRecreationToCompletion(&rig.host);
    try expectEqual(Layer.recovery_error, dialog.layer);
    try expectEqual(recreate.Step.step_4_write_local, dialog.recreate_state.failed_step.?);
    try expectEqual(recreate.Step.step_3_remove_environment, dialog.recreate_state.last_completed_step.?);
    const removals_after_write_fail = rig.fake.environment_removals;
    dialog.write_hooks = .{};
    try dialog.beginRetry(&rig.host);
    try dialog.runRecreationToCompletion(&rig.host);
    try expectEqual(Layer.root, dialog.layer);
    try expect(dialog.recreate_state.isComplete());
    try expectEqual(removals_after_write_fail, rig.fake.environment_removals);

    // Step 5 launch failure tracks failed step 5, then retry launches without repeating write/rm.
    try rig.router.openDialogForHost(.folders);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &rig.host);
    const third_dir = try testAbsPath(&tmp, allocator, "third-mount");
    defer allocator.free(third_dir);
    try tmp.dir.createDirPath(std.testing.io, "third-mount");
    try typeText(&dialog, &rig.host, third_dir);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    rig.spawner.fail_next_spawn = true;
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try dialog.runRecreationToCompletion(&rig.host);
    try expectEqual(Layer.recovery_error, dialog.layer);
    try expectEqual(recreate.Step.step_5_launch_agent, dialog.recreate_state.failed_step.?);
    const removals_after_launch_fail = rig.fake.environment_removals;
    try dialog.beginRetry(&rig.host);
    try dialog.runRecreationToCompletion(&rig.host);
    try expectEqual(Layer.root, dialog.layer);
    try expect(dialog.recreate_state.isComplete());
    try expectEqual(removals_after_launch_fail, rig.fake.environment_removals);
    try expect(rig.manager.hasAgent());

    // Exit (q) in recovery mode sets the non-zero exit code on the host and router.
    try rig.router.openDialogForHost(.folders);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &rig.host);
    const fourth_dir = try testAbsPath(&tmp, allocator, "fourth-mount");
    defer allocator.free(fourth_dir);
    try tmp.dir.createDirPath(std.testing.io, "fourth-mount");
    try typeText(&dialog, &rig.host, fourth_dir);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    rig.fake.remove_environment_failures_remaining = 1;
    rig.fake.fixtures.ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]";
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try dialog.runRecreationToCompletion(&rig.host);
    try expectEqual(Layer.recovery_error, dialog.layer);
    try expectEqual(tui.focus.DialogLayer.recovery_error, rig.router.focus.dialog.?.layer);
    const q_outcome = try rig.router.handleKey(.{ .codepoint = 'q' });
    try expectEqual(tui.router.Outcome.exit_pending, q_outcome);
    try expect(rig.router.exitRequested());
    try expectEqual(@as(u8, 1), rig.router.exitCode());
    try expectEqual(@as(?u8, 1), rig.host.exit_with_code);
}

test "FLD-REC-001.I5 drawRecreating paints warning border, step markers, and discards Esc/Alt+H/Ctrl+G" {
    // @test(FLD-REC-001.I5#f6e28d80)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_dir = try testAbsPath(&tmp, allocator, "local-mount");
    defer allocator.free(local_dir);
    try tmp.dir.createDirPath(std.testing.io, "local-mount");
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const local_yaml = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\
    , .{local_dir});
    defer allocator.free(local_yaml);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = local_yaml });

    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    rig.host.env_paths = &.{local_path};

    var session_dialog = SessionFoldersDialog.init(.{ .io = std.testing.io, .local_path = local_path });
    defer session_dialog.deinit();
    const provider = session_dialog.provider();
    rig.overlay_state.provider = &provider;
    try rig.router.openDialogForHost(.folders);
    try expect(session_dialog.dialog != null);

    // Select the local mount, toggle RO -> RW, confirm recreation via Router keys.
    _ = try rig.router.handleKey(.{ .codepoint = 'j' });
    _ = try rig.router.handleKey(.{ .codepoint = 'r' });
    try expectEqual(Layer.confirm_recreate, session_dialog.dialog.?.layer);
    try expectEqual(tui.focus.DialogLayer.confirm, rig.router.focus.dialog.?.layer);
    _ = try rig.router.handleKey(.{ .codepoint = vaxis.Key.enter });
    try expectEqual(Layer.recreating, session_dialog.dialog.?.layer);
    try expectEqual(tui.focus.DialogLayer.recreating, rig.router.focus.dialog.?.layer);
    try expectEqual(@as(usize, 0), rig.fake.environment_removals);

    var renderer = FoldersDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    const labels = [_][]const u8{
        "1. close VM console PTY",
        "2. detach and reap agent PTY",
        "3. sbx env rm --no-input --force",
        "4. write ./sbxenv.yaml atomically",
        "5. launch replacement agent PTY",
        "6. resynchronize events and approvals",
    };
    for (1..7) |step_number| {
        try expectEqual(@as(u8, @intCast(step_number)), session_dialog.dialog.?.recreate_state.nextStep().?.number());
        try renderer.drawIntoWindow(rootWindow(&screen), &session_dialog.dialog.?);
        try expectEqual(tui.tokens.warning_color.toVaxis(), screen.readCell(0, 0).?.style.fg);
        try expect(screen.readCell(0, 0).?.style.fg.rgb[0] == 0xfb);
        try expect(screen.readCell(0, 0).?.style.fg.rgb[1] == 0xbf);
        try expect(screen.readCell(0, 0).?.style.fg.rgb[2] == 0x24);
        const frame = try screenText(allocator, &screen);
        defer allocator.free(frame);
        try expect(std.mem.indexOf(u8, frame, "Recreating Sandbox (non-dismissible)") != null);
        try expect(std.mem.indexOf(u8, frame, "Esc and shortcuts are disabled while recreation is running") != null);
        for (labels, 0..) |label, idx| {
            const marker: []const u8 = if (idx + 1 < step_number)
                "[x]"
            else if (idx + 1 == step_number)
                "[>]"
            else
                "[ ]";
            const expected_line = try std.fmt.allocPrint(allocator, "{s} {s}", .{ marker, label });
            defer allocator.free(expected_line);
            try expect(std.mem.indexOf(u8, frame, expected_line) != null);
        }
        if (step_number == 3) {
            const removals_before = rig.fake.environment_removals;
            try expectEqual(tui.router.Outcome.overlay_key_ignored, try rig.router.handleKey(.{ .codepoint = vaxis.Key.escape }));
            try expectEqual(tui.router.Outcome.overlay_key_ignored, try rig.router.handleKey(.{ .codepoint = 'h', .mods = .{ .alt = true } }));
            try expectEqual(tui.router.Outcome.overlay_key_ignored, try rig.router.handleKey(.{ .codepoint = 'g', .mods = .{ .ctrl = true } }));
            try expectEqual(Layer.recreating, session_dialog.dialog.?.layer);
            try expectEqual(tui.focus.DialogLayer.recreating, rig.router.focus.dialog.?.layer);
            try expectEqual(@as(u8, 3), session_dialog.dialog.?.recreate_state.nextStep().?.number());
            try expectEqual(removals_before, rig.fake.environment_removals);
        }
        provider.vtable.tick.?(provider.ctx, &rig.host);
        if (step_number < 6) {
            try expectEqual(Layer.recreating, session_dialog.dialog.?.layer);
            try expectEqual(tui.focus.DialogLayer.recreating, rig.router.focus.dialog.?.layer);
        } else {
            try expectEqual(Layer.root, session_dialog.dialog.?.layer);
            try expectEqual(tui.focus.Focus.agent, rig.router.currentFocus());
            try expect(session_dialog.dialog.?.recreate_state.isComplete());
        }
    }
}

test "FLD-REC-001.E2 I8 Router to OverlayState SessionFoldersDialog step ticks retry and exit" {
    // @test(FLD-REC-001.E2#67917890)
    // @test(FLD-REC-001.I8#f2f9eda7)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_dir = try testAbsPath(&tmp, allocator, "local-mount");
    defer allocator.free(local_dir);
    try tmp.dir.createDirPath(std.testing.io, "local-mount");
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const local_yaml = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\sandboxOptions:
        \\  writableEnvFiles: false
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\
    , .{local_dir});
    defer allocator.free(local_yaml);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = local_yaml });

    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    rig.host.env_paths = &.{local_path};
    var session_dialog = SessionFoldersDialog.init(.{ .io = std.testing.io, .local_path = local_path });
    defer session_dialog.deinit();
    const provider = session_dialog.provider();
    rig.overlay_state.provider = &provider;

    // Confirm via Router -> OverlayState -> SessionFoldersDialog; no step runs on confirm.
    try rig.router.openDialogForHost(.folders);
    _ = try rig.router.handleKey(.{ .codepoint = 'j' });
    _ = try rig.router.handleKey(.{ .codepoint = 'r' });
    try expectEqual(tui.focus.DialogLayer.confirm, rig.router.focus.dialog.?.layer);
    _ = try rig.router.handleKey(.{ .codepoint = vaxis.Key.enter });
    try expectEqual(Layer.recreating, session_dialog.dialog.?.layer);
    try expectEqual(tui.focus.DialogLayer.recreating, rig.router.focus.dialog.?.layer);
    try expectEqual(@as(usize, 0), rig.fake.environment_removals);

    rig.fake.remove_environment_failures_remaining = 1;
    rig.fake.fixtures.ls_json = "[]";
    provider.vtable.tick.?(provider.ctx, &rig.host);
    try expectEqual(recreate.Step.step_1_close_vm, session_dialog.dialog.?.recreate_state.last_completed_step.?);
    provider.vtable.tick.?(provider.ctx, &rig.host);
    try expectEqual(recreate.Step.step_2_detach_agent, session_dialog.dialog.?.recreate_state.last_completed_step.?);
    provider.vtable.tick.?(provider.ctx, &rig.host);
    try expectEqual(Layer.recovery_error, session_dialog.dialog.?.layer);
    try expectEqual(tui.focus.DialogLayer.recovery_error, rig.router.focus.dialog.?.layer);
    try expectEqual(recreate.Step.step_3_remove_environment, session_dialog.dialog.?.recreate_state.failed_step.?);
    try expectEqual(recreate.Step.step_2_detach_agent, session_dialog.dialog.?.recreate_state.last_completed_step.?);
    try expectEqual(@as(usize, 1), rig.fake.environment_removals);

    // Retry r enters .recreating preserving the failed step for the first painted frame.
    try expectEqual(tui.router.Outcome.recreation_retrying, try rig.router.handleKey(.{ .codepoint = 'r' }));
    try expectEqual(Layer.recreating, session_dialog.dialog.?.layer);
    try expectEqual(tui.focus.DialogLayer.recreating, rig.router.focus.dialog.?.layer);
    try expectEqual(recreate.Step.step_3_remove_environment, session_dialog.dialog.?.recreate_state.failed_step.?);
    try expectEqual(recreate.Step.step_2_detach_agent, session_dialog.dialog.?.recreate_state.last_completed_step.?);
    var renderer = FoldersDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 18, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &session_dialog.dialog.?);
    const retry_frame = try screenText(allocator, &screen);
    defer allocator.free(retry_frame);
    try expect(std.mem.indexOf(u8, retry_frame, "[x] 2. detach and reap agent PTY") != null);
    try expect(std.mem.indexOf(u8, retry_frame, "[>] 3. sbx env rm --no-input --force") != null);
    try expectEqual(@as(usize, 1), rig.fake.environment_removals);

    provider.vtable.tick.?(provider.ctx, &rig.host);
    provider.vtable.tick.?(provider.ctx, &rig.host);
    provider.vtable.tick.?(provider.ctx, &rig.host);
    provider.vtable.tick.?(provider.ctx, &rig.host);
    try expectEqual(Layer.root, session_dialog.dialog.?.layer);
    try expect(session_dialog.dialog.?.recreate_state.isComplete());
    try expectEqual(tui.focus.Focus.agent, rig.router.currentFocus());
    try expectEqual(@as(usize, 1), rig.fake.environment_removals);
    try expect(rig.manager.hasAgent());

    // Failure again then Router q requests exit and records non-zero exit code.
    try rig.router.openDialogForHost(.folders);
    _ = try rig.router.handleKey(.{ .codepoint = 'j' });
    _ = try rig.router.handleKey(.{ .codepoint = 'r' });
    _ = try rig.router.handleKey(.{ .codepoint = vaxis.Key.enter });
    rig.fake.remove_environment_failures_remaining = 1;
    rig.fake.fixtures.ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]";
    provider.vtable.tick.?(provider.ctx, &rig.host);
    provider.vtable.tick.?(provider.ctx, &rig.host);
    provider.vtable.tick.?(provider.ctx, &rig.host);
    try expectEqual(Layer.recovery_error, session_dialog.dialog.?.layer);
    try expectEqual(tui.router.Outcome.exit_pending, try rig.router.handleKey(.{ .codepoint = 'q' }));
    try expect(rig.router.exitRequested());
    try expectEqual(@as(u8, 1), rig.router.exitCode());
    try expectEqual(@as(?u8, 1), rig.host.exit_with_code);
}

test "FLD-REC-001.I1 I6 toggle and removal persist into sbxenv.yaml preserving template header and inherited mounts" {
    // @test(FLD-REC-001.I1#22e1bafe)
    // @test(FLD-REC-001.I6#38d831ed)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const template_path = try std.fmt.allocPrint(allocator, "{s}/team.yaml", .{templates_dir});
    defer allocator.free(template_path);
    const inherited_dir = try testAbsPath(&tmp, allocator, "inherited-mount");
    defer allocator.free(inherited_dir);
    const first_dir = try testAbsPath(&tmp, allocator, "first-local");
    defer allocator.free(first_dir);
    const second_dir = try testAbsPath(&tmp, allocator, "second-local");
    defer allocator.free(second_dir);
    try tmp.dir.createDirPath(std.testing.io, "inherited-mount");
    try tmp.dir.createDirPath(std.testing.io, "first-local");
    try tmp.dir.createDirPath(std.testing.io, "second-local");
    const template_yaml = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\
    , .{inherited_dir});
    defer allocator.free(template_yaml);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/team.yaml", .data = template_yaml });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const local_yaml = try std.fmt.allocPrint(allocator,
        \\# perithek-template: team.yaml
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\sandboxOptions:
        \\  writableEnvFiles: false
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\  - path: {s}
        \\    readOnly: false
        \\
    , .{ first_dir, second_dir });
    defer allocator.free(local_yaml);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = local_yaml });

    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    rig.host.templates_dir = templates_dir;
    rig.host.env_paths = &.{ template_path, local_path };
    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{
        .local_path = local_path,
        .templates_dir = templates_dir,
    });
    defer dialog.deinit();
    try dialog.refresh();
    try expectEqual(@as(usize, 2), dialog.local_mounts.len);
    try expectEqual(@as(usize, 1), dialog.inherited_mounts.len);
    try expect(dialog.local_mounts[0].read_only);

    // Select first local mount, toggle RO -> RW, confirm, and drive recreation steps.
    try rig.router.openDialogForHost(.folders);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, &rig.host);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, &rig.host);
    try expectEqual(@as(usize, 2), dialog.selected);
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, &rig.host);
    try expectEqual(Layer.confirm_recreate, dialog.layer);
    try expect(!dialog.pending_mounts.?[0].read_only);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try expectEqual(Layer.recreating, dialog.layer);
    try dialog.runRecreationToCompletion(&rig.host);
    try expectEqual(Layer.root, dialog.layer);
    try expect(dialog.recreate_state.isComplete());
    try expectEqual(tui.focus.Focus.agent, rig.router.currentFocus());

    const after_toggle = try readFile(allocator, local_path);
    defer allocator.free(after_toggle);
    try expect(std.mem.startsWith(u8, after_toggle, "# perithek-template: team.yaml\n"));
    var doc_after_toggle = try yaml_codec.Document.parse(allocator, after_toggle);
    defer doc_after_toggle.deinit(allocator);
    try expectEqualStrings("team.yaml", doc_after_toggle.templateFilename().?);
    const toggled = try doc_after_toggle.additionalWorkspaces(allocator);
    defer {
        for (toggled) |*m| m.deinit(allocator);
        if (toggled.len > 0) allocator.free(toggled);
    }
    try expectEqual(@as(usize, 2), toggled.len);
    try expectEqualStrings(first_dir, toggled[0].path);
    try expect(!toggled[0].read_only);
    try expectEqualStrings(second_dir, toggled[1].path);
    try expect(!toggled[1].read_only);
    try expectEqual(@as(usize, 1), dialog.inherited_mounts.len);
    try expectEqualStrings(inherited_dir, dialog.inherited_mounts[0].path);
    const template_after_toggle = try readFile(allocator, template_path);
    defer allocator.free(template_after_toggle);
    try expectEqualStrings(template_yaml, template_after_toggle);

    // Reload dialog, select second local mount, remove it, confirm recreation.
    try rig.router.openDialogForHost(.folders);
    try dialog.refresh();
    try expectEqual(@as(usize, 2), dialog.local_mounts.len);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, &rig.host);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, &rig.host);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, &rig.host);
    try expectEqual(@as(usize, 3), dialog.selected);
    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, &rig.host);
    try expectEqual(Layer.confirm_recreate, dialog.layer);
    try expectEqual(@as(usize, 1), dialog.pending_mounts.?.len);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try expectEqual(Layer.recreating, dialog.layer);
    try dialog.runRecreationToCompletion(&rig.host);
    try expectEqual(Layer.root, dialog.layer);

    const after_remove = try readFile(allocator, local_path);
    defer allocator.free(after_remove);
    try expect(std.mem.startsWith(u8, after_remove, "# perithek-template: team.yaml\n"));
    var doc_after_remove = try yaml_codec.Document.parse(allocator, after_remove);
    defer doc_after_remove.deinit(allocator);
    try expectEqualStrings("team.yaml", doc_after_remove.templateFilename().?);
    const remaining = try doc_after_remove.additionalWorkspaces(allocator);
    defer {
        for (remaining) |*m| m.deinit(allocator);
        if (remaining.len > 0) allocator.free(remaining);
    }
    try expectEqual(@as(usize, 1), remaining.len);
    try expectEqualStrings(first_dir, remaining[0].path);
    try expect(!remaining[0].read_only);
    try expect(std.mem.indexOf(u8, after_remove, second_dir) == null);
    try expectEqual(@as(usize, 1), dialog.inherited_mounts.len);
    try expectEqualStrings(inherited_dir, dialog.inherited_mounts[0].path);
    const template_after_remove = try readFile(allocator, template_path);
    defer allocator.free(template_after_remove);
    try expectEqualStrings(template_yaml, template_after_remove);
}

test "FLD-REC-001.I1 I8 SessionFoldersDialog provider opens, forwards keys, draws, and handles retry notice" {
    // @test(FLD-REC-001.I1#22e1bafe)
    // @test(FLD-REC-001.I8#f2f9eda7)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data =
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\sandboxOptions:
        \\  writableEnvFiles: false
        \\
        ,
    });
    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    rig.host.env_paths = &.{local_path};

    var session_dialog = SessionFoldersDialog.init(.{ .io = std.testing.io });
    defer session_dialog.deinit();
    const provider = session_dialog.provider();
    rig.overlay_state.provider = &provider;

    try rig.router.openDialogForHost(.folders);
    try expect(session_dialog.dialog != null);
    try expectEqual(@as(u32, 1), rig.router.menu_model.counts.mount_count);
    try expectEqual(tui.focus.Focus.dialog, rig.router.currentFocus());

    // Menus/shortcuts disabled while add form open; Esc cancels sublayer.
    _ = try rig.router.handleKey(.{ .codepoint = 'a' });
    try expectEqual(tui.focus.DialogLayer.sub_form, rig.router.focus.dialog.?.layer);
    _ = try rig.router.handleKey(.{ .codepoint = vaxis.Key.escape });
    try expectEqual(tui.focus.DialogLayer.root, rig.router.focus.dialog.?.layer);

    // Render through provider.
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try expect(provider.vtable.draw.?(provider.ctx, &rig.host, rootWindow(&screen), .folders));
    const text = try screenText(allocator, &screen);
    defer allocator.free(text);
    try expect(std.mem.indexOf(u8, text, "Workspace: .") != null);

    // Esc from root closes dialog and returns focus to AGENT.
    _ = try rig.router.handleKey(.{ .codepoint = vaxis.Key.escape });
    try expectEqual(tui.focus.Focus.agent, rig.router.currentFocus());
}

test "FLD-REC-001.SEC-DSP-001 renderer sanitizes adversarial mount fields and error text" {
    // @test(SEC-DSP-001.I1#537d2660)
    // @test(SEC-DSP-001.E1#827c213d)
    const allocator = std.testing.allocator;
    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{});
    defer dialog.deinit();
    dialog.error_text = try allocator.dupe(u8, "bad\x1b[31mred\x1b]2;hijack\x07\u{202E}\xff-tail");
    dialog.local_mounts = try allocator.alloc(yaml_codec.Mount, 1);
    dialog.local_mounts[0] = .{
        .path = try allocator.dupe(u8, "/tmp/\x1b]2;evil\x07\u{202E}path"),
        .target = try allocator.dupe(u8, "/tgt/\x1b[31m"),
        .read_only = false,
    };
    var renderer = FoldersDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const text = try screenText(allocator, &screen);
    defer allocator.free(text);
    try expect(std.mem.indexOf(u8, text, "hijack") == null);
    try expect(std.mem.indexOf(u8, text, "evil") == null);
    try expect(std.mem.indexOfScalar(u8, text, 0x1b) == null);
    try expect(std.mem.indexOfScalar(u8, text, 0x07) == null);
    try expect(std.mem.indexOf(u8, text, "\u{202E}") == null);
    try expect(std.mem.indexOf(u8, text, "\u{FFFD}") != null);
}

test "FLD-REC-001.E2 property: sanitized recreation errors contain no controls or bidi" {
    // @property(FLD-REC-001.E2#67917890)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const sample = try testutil.randomAdversarialString(allocator, rng, 5);
            defer allocator.free(sample);
            var state = recreate.State.init(allocator);
            defer state.deinit();
            state.setErrorText(sample);
            const clean = state.error_text orelse "";
            try std.testing.expect(std.mem.indexOfScalar(u8, clean, 0x1b) == null);
            // No C0 control bytes at all (including tab/CR/LF) and no DEL.
            for (clean) |byte| {
                try std.testing.expect(byte >= 0x20);
                try std.testing.expect(byte != 0x7f);
            }
            try std.testing.expect(std.unicode.utf8ValidateSlice(clean));
            var it = std.unicode.Utf8View.initUnchecked(clean).iterator();
            while (it.nextCodepoint()) |cp| {
                // No C1 controls and none of the 9 Unicode bidi overrides/isolates.
                try std.testing.expect(!(cp >= 0x80 and cp <= 0x9F));
                try std.testing.expect(!(cp >= 0x202A and cp <= 0x202E));
                try std.testing.expect(!(cp >= 0x2066 and cp <= 0x2069));
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "FLD-REC-001.I1 property: FoldersDialog renderer output is always control-free for adversarial fields" {
    // @property(FLD-REC-001.I1#22e1bafe)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const sample = try testutil.randomAdversarialString(allocator, rng, 4);
            defer allocator.free(sample);
            var dialog = try FoldersDialog.init(allocator, std.testing.io, sample, .{});
            defer dialog.deinit();
            dialog.error_text = try allocator.dupe(u8, sample);
            var renderer = FoldersDialogRenderer.init(allocator);
            defer renderer.deinit();
            var screen = try vaxis.Screen.init(allocator, .{ .rows = 8, .cols = 36, .x_pixel = 0, .y_pixel = 0 });
            defer screen.deinit(allocator);
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
            const text = try screenText(allocator, &screen);
            defer allocator.free(text);
            try std.testing.expect(std.mem.indexOfScalar(u8, text, 0x1b) == null);
            try std.testing.expect(std.mem.indexOfScalar(u8, text, 0x07) == null);
            try std.testing.expect(std.mem.indexOf(u8, text, "\u{202E}") == null);
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "FLD-REC-001.I1 FoldersDialog renderer and modal state are OOM-safe under checkAllAllocationFailures" {
    // @test(FLD-REC-001.I1#22e1bafe)
    var screen = try vaxis.Screen.init(std.testing.allocator, .{ .rows = 12, .cols = 60, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(std.testing.allocator);
    const Runner = struct {
        fn run(alloc: std.mem.Allocator, scr: *vaxis.Screen) !void {
            var dialog = try FoldersDialog.init(alloc, std.testing.io, "claude-demo", .{});
            defer dialog.deinit();
            dialog.error_text = try alloc.dupe(u8, "sanitized \x1b[31merror\x07 text");
            var renderer = FoldersDialogRenderer.init(alloc);
            defer renderer.deinit();
            renderer.drawIntoWindow(rootWindow(scr), &dialog) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.ExplicitHostUserActionRequired => return error.TestUnexpectedResult,
            };
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.run, .{&screen});
}

test "FoldersDialogRenderer draws animated spinner glyph on active recreating step" {
    const allocator = std.testing.allocator;
    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{});
    defer dialog.deinit();
    dialog.layer = .recreating;
    dialog.spinner_frame = 1;

    var renderer = FoldersDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 12, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);

    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const frame1 = try screenText(allocator, &screen);
    defer allocator.free(frame1);
    try std.testing.expect(std.mem.indexOf(u8, frame1, "[>]") != null);
    try std.testing.expect(std.mem.indexOf(u8, frame1, tui.loader.spinner_frames[1]) != null);

    dialog.spinner_frame = 4;
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const frame4 = try screenText(allocator, &screen);
    defer allocator.free(frame4);
    try std.testing.expect(std.mem.indexOf(u8, frame4, tui.loader.spinner_frames[4]) != null);
}

test "FLD-REC-001.I1 TUI-NAV-001.I7 FoldersDialog PageUp/PageDown moves mount selection by one page with authz" {
    // @test(FLD-REC-001.I1#22e1bafe)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var yaml_buf: std.ArrayList(u8) = .empty;
    defer yaml_buf.deinit(allocator);
    try yaml_buf.appendSlice(allocator, "schemaVersion: 1\nname: claude-demo\nagent: claude\nworkspace: .\nadditionalWorkspaces:\n");
    for (0..8) |i| {
        const name = try std.fmt.allocPrint(allocator, "mount-{d}", .{i});
        defer allocator.free(name);
        try tmp.dir.createDirPath(std.testing.io, name);
        const path = try testAbsPath(&tmp, allocator, name);
        defer allocator.free(path);
        const line = try std.fmt.allocPrint(allocator, "  - path: {s}\n    readOnly: true\n", .{path});
        defer allocator.free(line);
        try yaml_buf.appendSlice(allocator, line);
    }
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = yaml_buf.items });
    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.refresh();
    try std.testing.expectEqual(@as(usize, 9), dialog.totalRows());
    dialog.visible_rows = 4; // page size = 3

    try std.testing.expectEqual(Key.page_down, mapKey(.{ .codepoint = vaxis.Key.page_down }).?);
    try std.testing.expectEqual(Key.page_up, mapKey(.{ .codepoint = vaxis.Key.page_up }).?);
    try dialog.handleKey(.page_down, .host_user_key, &rig.host);
    try std.testing.expectEqual(@as(usize, 3), dialog.selected);
    try dialog.handleKey(.page_down, .host_user_key, &rig.host);
    try std.testing.expectEqual(@as(usize, 6), dialog.selected);
    try dialog.handleKey(.page_down, .host_user_key, &rig.host);
    try std.testing.expectEqual(@as(usize, 8), dialog.selected);
    try dialog.handleKey(.page_up, .host_user_key, &rig.host);
    try std.testing.expectEqual(@as(usize, 5), dialog.selected);
    try std.testing.expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.page_down, .daemon_event, &rig.host));
    try std.testing.expectEqual(@as(usize, 5), dialog.selected);
    try std.testing.expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.page_up, .automatic_timer, &rig.host));
    try std.testing.expectEqual(@as(usize, 5), dialog.selected);
}

test "FLD-REC-001.I1 edit in place and staged multi-folder changes commit through one recreation confirmation" {
    // @test(FLD-REC-001.I1#22e1bafe)
    // @test(FLD-REC-001.I4#307404c8)
    // @test(FLD-REC-001.I6#38d831ed)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const dir_a = try testAbsPath(&tmp, allocator, "m-a");
    defer allocator.free(dir_a);
    const dir_b = try testAbsPath(&tmp, allocator, "m-b");
    defer allocator.free(dir_b);
    const dir_c = try testAbsPath(&tmp, allocator, "m-c");
    defer allocator.free(dir_c);
    const dir_d = try testAbsPath(&tmp, allocator, "m-d");
    defer allocator.free(dir_d);
    try tmp.dir.createDirPath(std.testing.io, "m-a");
    try tmp.dir.createDirPath(std.testing.io, "m-b");
    try tmp.dir.createDirPath(std.testing.io, "m-c");
    try tmp.dir.createDirPath(std.testing.io, "m-d");
    const original = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\sandboxOptions:
        \\  writableEnvFiles: false
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    target: /workspace/a
        \\    readOnly: true
        \\  - path: {s}
        \\    target: /workspace/b
        \\    readOnly: true
        \\  - path: {s}
        \\    target: /workspace/c
        \\    readOnly: true
        \\
    , .{ dir_a, dir_b, dir_c });
    defer allocator.free(original);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });

    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    rig.host.env_paths = &.{local_path};
    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.refresh();
    try std.testing.expectEqual(@as(usize, 3), dialog.local_mounts.len);

    // Primary mount cannot be edited.
    dialog.selected = 0;
    try dialog.handleKey(.{ .char = 'e' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(std.mem.indexOf(u8, dialog.inlineError().?, "primary") != null);

    // Edit A in place: prefill path/target/RO, change target and RO.
    dialog.selected = 1;
    try dialog.handleKey(.{ .char = 'e' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.edit_form, dialog.layer);
    try std.testing.expectEqualStrings(dir_a, dialog.form.host());
    try std.testing.expectEqualStrings("/workspace/a", dialog.form.target());
    try std.testing.expect(dialog.form.read_only);
    try dialog.handleKey(.tab, .host_user_key, &rig.host);
    while (dialog.form.target_len > 0) try dialog.handleKey(.backspace, .host_user_key, &rig.host);
    try typeText(&dialog, &rig.host, "/workspace/a-edited");
    try dialog.handleKey(.tab, .host_user_key, &rig.host);
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, &rig.host);
    try std.testing.expect(!dialog.form.read_only);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.confirm_recreate, dialog.layer);
    try std.testing.expectEqual(@as(usize, 3), dialog.pending_mounts.?.len);
    try std.testing.expectEqualStrings("/workspace/a-edited", dialog.pending_mounts.?[0].target.?);
    try std.testing.expect(!dialog.pending_mounts.?[0].read_only);

    // Stage removal of B from within the same confirmation modal.
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(@as(usize, 2), dialog.selected);
    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.confirm_recreate, dialog.layer);
    try std.testing.expectEqual(@as(usize, 2), dialog.pending_mounts.?.len);
    try std.testing.expectEqualStrings(dir_a, dialog.pending_mounts.?[0].path);
    try std.testing.expectEqualStrings(dir_c, dialog.pending_mounts.?[1].path);

    // Stage addition of D through the same confirmation; Esc from the form
    // returns to confirmation with prior staged edits preserved.
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.add_form, dialog.layer);
    try dialog.handlePaste(dir_d, .host_user_key);
    try dialog.handleKey(.escape, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.confirm_recreate, dialog.layer);
    try std.testing.expectEqual(@as(usize, 2), dialog.pending_mounts.?.len);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &rig.host);
    try dialog.handlePaste(dir_d, .host_user_key);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.confirm_recreate, dialog.layer);
    try std.testing.expectEqual(@as(usize, 3), dialog.pending_mounts.?.len);
    try std.testing.expectEqualStrings(dir_d, dialog.pending_mounts.?[2].path);

    // Stage an in-place edit of C while still in confirmation.
    try dialog.handleKey(.{ .char = 'e' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.edit_form, dialog.layer);
    try std.testing.expectEqualStrings(dir_c, dialog.form.host());
    try dialog.handleKey(.tab, .host_user_key, &rig.host);
    while (dialog.form.target_len > 0) try dialog.handleKey(.backspace, .host_user_key, &rig.host);
    try typeText(&dialog, &rig.host, "/workspace/c-edited");
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.confirm_recreate, dialog.layer);
    try std.testing.expectEqual(@as(usize, 3), dialog.pending_mounts.?.len);
    try std.testing.expectEqualStrings("/workspace/c-edited", dialog.pending_mounts.?[1].target.?);

    // A single confirmation commits all staged adds/edits/removals together.
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.recreating, dialog.layer);
    try dialog.runRecreationToCompletion(&rig.host);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqual(@as(usize, 1), rig.fake.environment_removals);
    const written = try readFile(allocator, local_path);
    defer allocator.free(written);
    var doc = try yaml_codec.Document.parse(allocator, written);
    defer doc.deinit(allocator);
    const mounts = try doc.additionalWorkspaces(allocator);
    defer {
        for (mounts) |*m| m.deinit(allocator);
        if (mounts.len > 0) allocator.free(mounts);
    }
    try std.testing.expectEqual(@as(usize, 3), mounts.len);
    try std.testing.expectEqualStrings(dir_a, mounts[0].path);
    try std.testing.expectEqualStrings("/workspace/a-edited", mounts[0].target.?);
    try std.testing.expect(!mounts[0].read_only);
    try std.testing.expectEqualStrings(dir_c, mounts[1].path);
    try std.testing.expectEqualStrings("/workspace/c-edited", mounts[1].target.?);
    try std.testing.expectEqualStrings(dir_d, mounts[2].path);
    try std.testing.expect(std.mem.indexOf(u8, written, dir_b) == null);
}

test "FLD-REC-001.E1 edit rejects primary, inherited, duplicate path, and writable command-secret enclosure" {
    // @test(FLD-REC-001.E1#d773eb01)
    // @test(FLD-REC-001.I1#22e1bafe)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const inherited_dir = try testAbsPath(&tmp, allocator, "inherited");
    defer allocator.free(inherited_dir);
    const dir_a = try testAbsPath(&tmp, allocator, "a");
    defer allocator.free(dir_a);
    const dir_b = try testAbsPath(&tmp, allocator, "b");
    defer allocator.free(dir_b);
    try tmp.dir.createDirPath(std.testing.io, "inherited");
    try tmp.dir.createDirPath(std.testing.io, "a");
    try tmp.dir.createDirPath(std.testing.io, "b");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "a/secret-bin", .data = "#!/bin/sh\n" });
    const template_yaml = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\secrets:
        \\  declared:
        \\    command: {s}/secret-bin arg
        \\    refresh: 30m
        \\
    , .{ inherited_dir, dir_a });
    defer allocator.free(template_yaml);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/team.yaml", .data = template_yaml });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const local_yaml = try std.fmt.allocPrint(allocator,
        \\# perithek-template: team.yaml
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\  - path: {s}
        \\    readOnly: true
        \\
    , .{ dir_a, dir_b });
    defer allocator.free(local_yaml);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = local_yaml });
    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    rig.host.templates_dir = templates_dir;
    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{
        .local_path = local_path,
        .templates_dir = templates_dir,
    });
    defer dialog.deinit();
    try dialog.refresh();

    // Inherited row cannot be edited.
    dialog.selected = 1;
    try dialog.handleKey(.{ .char = 'e' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(std.mem.indexOf(u8, dialog.inlineError().?, "inherited") != null);

    // Invalid container target rejected inline.
    dialog.selected = 2;
    try dialog.handleKey(.{ .char = 'e' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.edit_form, dialog.layer);
    try dialog.handleKey(.tab, .host_user_key, &rig.host);
    try typeText(&dialog, &rig.host, "/workspace/../etc");
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.edit_form, dialog.layer);
    try std.testing.expect(std.mem.indexOf(u8, dialog.inlineError().?, "target") != null);
    try dialog.handleKey(.escape, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.root, dialog.layer);

    // Duplicate host path (same as second local mount) rejected.
    dialog.selected = 2;
    try dialog.handleKey(.{ .char = 'e' }, .host_user_key, &rig.host);
    while (dialog.form.host_len > 0) try dialog.handleKey(.backspace, .host_user_key, &rig.host);
    try typeText(&dialog, &rig.host, dir_b);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.edit_form, dialog.layer);
    try std.testing.expect(std.mem.indexOf(u8, dialog.inlineError().?, "duplicate") != null);
    try dialog.handleKey(.escape, .host_user_key, &rig.host);

    // Editing the first mount to writable (RW) over command-secret path rejected.
    dialog.selected = 2;
    try dialog.handleKey(.{ .char = 'e' }, .host_user_key, &rig.host);
    try std.testing.expect(dialog.form.read_only);
    try dialog.handleKey(.tab, .host_user_key, &rig.host);
    try dialog.handleKey(.tab, .host_user_key, &rig.host);
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, &rig.host);
    try std.testing.expect(!dialog.form.read_only);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.edit_form, dialog.layer);
    try std.testing.expect(std.mem.indexOf(u8, dialog.inlineError().?, "command secret") != null);
    try std.testing.expect(dialog.pending_mounts == null);
}

test "FLD-REC-001.I1 FoldersDialog renders active light theme surfaces, selection, and confirm border" {
    // @test(FLD-REC-001.I1#22e1bafe)
    const allocator = std.testing.allocator;
    const previous = tui.tokens.activeTheme();
    defer tui.tokens.setActiveTheme(previous);
    tui.tokens.setActiveTheme(tui.tokens.light_theme);
    const light = tui.tokens.light_theme;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_a = try testAbsPath(&tmp, allocator, "a");
    defer allocator.free(dir_a);
    try tmp.dir.createDirPath(std.testing.io, "a");
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const local_yaml = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\
    , .{dir_a});
    defer allocator.free(local_yaml);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = local_yaml });
    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    rig.host.env_paths = &.{local_path};
    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.refresh();
    var renderer = FoldersDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 18, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(light.border_dialog.toVaxis(), screen.readCell(0, 0).?.style.fg);
    try std.testing.expectEqual(light.surface_panel.toVaxis(), screen.readCell(1, 1).?.style.bg);
    try std.testing.expectEqual(light.surface_selection.toVaxis(), screen.readCell(2, 2).?.style.bg);
    try std.testing.expect(dialog.visible_rows >= 1);

    dialog.selected = 1;
    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.confirm_recreate, dialog.layer);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(light.border_danger.toVaxis(), screen.readCell(0, 0).?.style.fg);
}

test "FLD-REC-001.I4 cancel staged multi-folder confirmation via Esc and n clamps selected with zero mutation" {
    // @test(FLD-REC-001.I4#307404c8)
    // @test(FLD-REC-001.I1#22e1bafe)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const dir_a = try testAbsPath(&tmp, allocator, "dir-a");
    defer allocator.free(dir_a);
    const dir_b = try testAbsPath(&tmp, allocator, "dir-b");
    defer allocator.free(dir_b);
    const dir_c = try testAbsPath(&tmp, allocator, "dir-c");
    defer allocator.free(dir_c);
    try tmp.dir.createDirPath(std.testing.io, "dir-a");
    try tmp.dir.createDirPath(std.testing.io, "dir-b");
    try tmp.dir.createDirPath(std.testing.io, "dir-c");
    const original = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\  - path: {s}
        \\    readOnly: true
        \\
    , .{ dir_a, dir_b });
    defer allocator.free(original);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });
    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    rig.host.env_paths = &.{local_path};
    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.refresh();
    try std.testing.expectEqual(@as(usize, 3), dialog.totalRows());

    // Stage addition of dir-c (growing totalRows 3 -> 4) and edit dir-a target (still RO), then move selection onto row 3 (OOB for original list).
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &rig.host);
    try dialog.handlePaste(dir_c, .host_user_key);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.confirm_recreate, dialog.layer);
    try std.testing.expectEqual(@as(usize, 3), dialog.pending_mounts.?.len);
    try std.testing.expectEqual(@as(usize, 4), dialog.totalRows());
    dialog.selected = 1;
    try dialog.handleKey(.{ .char = 'e' }, .host_user_key, &rig.host);
    try dialog.handleKey(.tab, .host_user_key, &rig.host);
    try dialog.handlePaste("/workspace/a", .host_user_key);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.confirm_recreate, dialog.layer);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, &rig.host);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(@as(usize, 3), dialog.selected);
    try dialog.handleKey(.escape, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(dialog.pending_mounts == null);
    try std.testing.expectEqual(@as(usize, 3), dialog.totalRows());
    try std.testing.expectEqual(@as(usize, 2), dialog.selected);

    // Repeat net-addition staging and cancel with 'n' while selected == 3.
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &rig.host);
    try dialog.handlePaste(dir_c, .host_user_key);
    try dialog.handleKey(.enter, .host_user_key, &rig.host);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(@as(usize, 3), dialog.selected);
    try dialog.handleKey(.{ .char = 'n' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(dialog.pending_mounts == null);
    try std.testing.expectEqual(@as(usize, 3), dialog.totalRows());
    try std.testing.expectEqual(@as(usize, 2), dialog.selected);

    try std.testing.expectEqual(@as(usize, 0), rig.fake.environment_removals);
    try std.testing.expectEqual(@as(usize, 0), rig.fake.environment_runs);
    try std.testing.expectEqual(@as(usize, 0), rig.fake.secret_removals);
    try std.testing.expectEqual(@as(usize, 0), rig.fake.secret_lists);
    const after = try readFile(allocator, local_path);
    defer allocator.free(after);
    try std.testing.expectEqualStrings(original, after);
}

test "FLD-REC-001.I1 removing the last local mount clamps selection to the new last row" {
    // @test(FLD-REC-001.I1#22e1bafe)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const dir_a = try testAbsPath(&tmp, allocator, "dir-a");
    defer allocator.free(dir_a);
    const dir_b = try testAbsPath(&tmp, allocator, "dir-b");
    defer allocator.free(dir_b);
    try tmp.dir.createDirPath(std.testing.io, "dir-a");
    try tmp.dir.createDirPath(std.testing.io, "dir-b");
    const original = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\  - path: {s}
        \\    readOnly: true
        \\
    , .{ dir_a, dir_b });
    defer allocator.free(original);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });
    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.refresh();
    try std.testing.expectEqual(@as(usize, 3), dialog.totalRows());

    dialog.selected = 2;
    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.confirm_recreate, dialog.layer);
    try std.testing.expectEqual(@as(usize, 1), dialog.pending_mounts.?.len);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected);

    // Editing the clamped row edits dir-a, not a bogus inherited mount.
    try dialog.handleKey(.{ .char = 'e' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.edit_form, dialog.layer);
    try std.testing.expectEqualStrings(dir_a, dialog.form.host());
    try dialog.handleKey(.escape, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.confirm_recreate, dialog.layer);
    try std.testing.expect(dialog.inlineError() == null);

    // Toggling the clamped row toggles dir-a cleanly.
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.confirm_recreate, dialog.layer);
    try std.testing.expect(dialog.inlineError() == null);
    try std.testing.expect(!dialog.pending_mounts.?[0].read_only);

    // Removing the final local mount clamps selection to the primary row.
    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.confirm_recreate, dialog.layer);
    try std.testing.expectEqual(@as(usize, 0), dialog.pending_mounts.?.len);
    try std.testing.expectEqual(@as(usize, 0), dialog.selected);
}

test "FLD-REC-001.I1 TUI-NAV-001.I7 confirm_recreate renders staged mounts, selection, and inline error in danger" {
    // @test(FLD-REC-001.I1#22e1bafe)
    // @test(FLD-REC-001.E1#d773eb01)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    const previous = tui.tokens.activeTheme();
    defer tui.tokens.setActiveTheme(previous);
    tui.tokens.setActiveTheme(tui.tokens.light_theme);
    const light = tui.tokens.light_theme;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const dir_a = try testAbsPath(&tmp, allocator, "dir-a");
    defer allocator.free(dir_a);
    const dir_b = try testAbsPath(&tmp, allocator, "dir-b");
    defer allocator.free(dir_b);
    try tmp.dir.createDirPath(std.testing.io, "dir-a");
    try tmp.dir.createDirPath(std.testing.io, "dir-b");
    const original = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\  - path: {s}
        \\    readOnly: true
        \\
    , .{ dir_a, dir_b });
    defer allocator.free(original);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });
    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.refresh();
    var renderer = FoldersDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 180, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);

    dialog.selected = 2;
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.confirm_recreate, dialog.layer);
    try std.testing.expect(dialog.pending_mounts != null);
    try dialog.handleKey(.{ .char = 'k' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expect(dialog.visible_rows >= 1);
    const selected_row = (try screenRowContaining(allocator, &screen, dir_a)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(light.surface_selection.toVaxis(), screen.readCell(2, selected_row).?.style.bg);
    const other_row = (try screenRowContaining(allocator, &screen, dir_b)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(light.surface_panel.toVaxis(), screen.readCell(2, other_row).?.style.bg);

    // Refused mutation on the primary row renders inlineError in theme.danger.
    try dialog.handleKey(.{ .char = 'k' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(@as(usize, 0), dialog.selected);
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.confirm_recreate, dialog.layer);
    try std.testing.expect(dialog.inlineError() != null);
    try std.testing.expect(std.mem.indexOf(u8, dialog.inlineError().?, "primary") != null);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const error_row = (try screenRowContaining(allocator, &screen, "refused:")) orelse return error.TestUnexpectedResult;
    try std.testing.expect(screenRowHasStyledAscii(&screen, error_row, "refused:", light.danger));
}

test "FLD-REC-001.I1 TUI-NAV-001.I7 FoldersDialog rendered scroll window advances on PageDown/PageUp" {
    // @test(FLD-REC-001.I1#22e1bafe)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var yaml_buf: std.ArrayList(u8) = .empty;
    defer yaml_buf.deinit(allocator);
    try yaml_buf.appendSlice(allocator, "schemaVersion: 1\nname: claude-demo\nagent: claude\nworkspace: .\nadditionalWorkspaces:\n");
    for (0..8) |i| {
        const name = try std.fmt.allocPrint(allocator, "mount-{d}", .{i});
        defer allocator.free(name);
        try tmp.dir.createDirPath(std.testing.io, name);
        const path = try testAbsPath(&tmp, allocator, name);
        defer allocator.free(path);
        const line = try std.fmt.allocPrint(allocator, "  - path: {s}\n    readOnly: true\n", .{path});
        defer allocator.free(line);
        try yaml_buf.appendSlice(allocator, line);
    }
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = yaml_buf.items });
    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.refresh();
    var renderer = FoldersDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 8, .cols = 180, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);

    try dialog.handleKey(.down, .host_user_key, &rig.host);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(@as(usize, 3), dialog.visible_rows); // page size = 2
    {
        const before = try screenText(allocator, &screen);
        defer allocator.free(before);
        try std.testing.expect(std.mem.indexOf(u8, before, "Workspace: .") != null);
        try std.testing.expect(std.mem.indexOf(u8, before, "mount-2") == null);
    }
    try dialog.handleKey(.page_down, .host_user_key, &rig.host);
    try std.testing.expectEqual(@as(usize, 3), dialog.selected);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    {
        const after = try screenText(allocator, &screen);
        defer allocator.free(after);
        try std.testing.expect(std.mem.indexOf(u8, after, "Workspace: .") == null);
        try std.testing.expect(std.mem.indexOf(u8, after, "mount-2") != null);
    }
    try dialog.handleKey(.page_up, .host_user_key, &rig.host);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    {
        const back = try screenText(allocator, &screen);
        defer allocator.free(back);
        try std.testing.expect(std.mem.indexOf(u8, back, "Workspace: .") != null);
        try std.testing.expect(std.mem.indexOf(u8, back, "mount-2") == null);
    }

    // Enter confirm_recreate and verify PageDown/PageUp advance the staged mount scroll window.
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.confirm_recreate, dialog.layer);
    var confirm_screen = try vaxis.Screen.init(allocator, .{ .rows = 12, .cols = 180, .x_pixel = 0, .y_pixel = 0 });
    defer confirm_screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&confirm_screen), &dialog);
    try std.testing.expectEqual(@as(usize, 3), dialog.visible_rows); // page size = 2
    try dialog.handleKey(.page_down, .host_user_key, &rig.host);
    try std.testing.expectEqual(@as(usize, 3), dialog.selected);
    try renderer.drawIntoWindow(rootWindow(&confirm_screen), &dialog);
    {
        const after = try screenText(allocator, &confirm_screen);
        defer allocator.free(after);
        try std.testing.expect(std.mem.indexOf(u8, after, "Workspace: .") == null);
        try std.testing.expect(std.mem.indexOf(u8, after, "mount-2") != null);
    }
    try dialog.handleKey(.page_up, .host_user_key, &rig.host);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected);
    try renderer.drawIntoWindow(rootWindow(&confirm_screen), &dialog);
    {
        const back = try screenText(allocator, &confirm_screen);
        defer allocator.free(back);
        try std.testing.expect(std.mem.indexOf(u8, back, "Workspace: .") != null);
    }
}

test "FLD-REC-001.I1 staged edit/remove flow and renderer pass checkAllAllocationFailures" {
    // @test(FLD-REC-001.I1#22e1bafe)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_a = try testAbsPath(&tmp, allocator, "a");
    defer allocator.free(dir_a);
    const dir_b = try testAbsPath(&tmp, allocator, "b");
    defer allocator.free(dir_b);
    try tmp.dir.createDirPath(std.testing.io, "a");
    try tmp.dir.createDirPath(std.testing.io, "b");
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const local_yaml = try std.fmt.allocPrint(allocator,
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: {s}
        \\    readOnly: true
        \\  - path: {s}
        \\    readOnly: true
        \\
    , .{ dir_a, dir_b });
    defer allocator.free(local_yaml);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = local_yaml });
    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 16, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    const Runner = struct {
        fn run(alloc: std.mem.Allocator, host: *tui.session.DialogHost, path_a: []const u8, path_b: []const u8, scr: *vaxis.Screen) !void {
            var dialog = try FoldersDialog.init(alloc, std.testing.io, "claude-demo", .{ .local_path = "/tmp/sbxenv.yaml" });
            defer dialog.deinit();
            const mounts = alloc.alloc(yaml_codec.Mount, 2) catch return error.OutOfMemory;
            mounts[0] = .{ .path = &.{}, .target = null, .read_only = true };
            mounts[1] = .{ .path = &.{}, .target = null, .read_only = true };
            dialog.local_mounts = mounts;
            const copy_a = alloc.dupe(u8, path_a) catch return error.OutOfMemory;
            mounts[0].path = copy_a;
            const copy_b = alloc.dupe(u8, path_b) catch return error.OutOfMemory;
            mounts[1].path = copy_b;
            dialog.selected = 1;
            try dialog.handleKey(.{ .char = 'e' }, .host_user_key, host);
            try dialog.handleKey(.tab, .host_user_key, host);
            try dialog.handleKey(.backspace, .host_user_key, host);
            try dialog.handleKey(.enter, .host_user_key, host);
            try dialog.handleKey(.{ .char = 'j' }, .host_user_key, host);
            try dialog.handleKey(.{ .char = 'd' }, .host_user_key, host);
            var renderer = FoldersDialogRenderer.init(alloc);
            defer renderer.deinit();
            try renderer.drawIntoWindow(rootWindow(scr), &dialog);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.run, .{ &rig.host, dir_a, dir_b, &screen });
}

test "FLD-REC-001.I1 TUI-NAV-001.I8 FoldersDialog Shift+Tab reverse-cycles mount form fields with authz" {
    // @test(TUI-NAV-001.I8#020bb9bb)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const rig = try defaultRig(allocator, .{});
    defer rig.deinit();
    rig.host.local_sbxenv_path = local_path;
    var dialog = try FoldersDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer dialog.deinit();

    try std.testing.expectEqual(Key.shift_tab, mapKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }).?);
    try std.testing.expectEqual(Key.tab, mapKey(.{ .codepoint = vaxis.Key.tab }).?);

    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &rig.host);
    try std.testing.expectEqual(Layer.add_form, dialog.layer);
    try std.testing.expectEqual(AddField.host_path, dialog.form.field);

    try dialog.handleKey(.shift_tab, .host_user_key, &rig.host);
    try std.testing.expectEqual(AddField.read_only, dialog.form.field);
    var renderer = FoldersDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    {
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, "> [x] read only (:ro)") != null);
    }

    try dialog.handleKey(.shift_tab, .host_user_key, &rig.host);
    try std.testing.expectEqual(AddField.target_path, dialog.form.field);
    try dialog.handleKey(.shift_tab, .host_user_key, &rig.host);
    try std.testing.expectEqual(AddField.host_path, dialog.form.field);
    try dialog.handleKey(.tab, .host_user_key, &rig.host);
    try std.testing.expectEqual(AddField.target_path, dialog.form.field);
    try dialog.handleKey(.tab, .host_user_key, &rig.host);
    try std.testing.expectEqual(AddField.read_only, dialog.form.field);
    try dialog.handleKey(.tab, .host_user_key, &rig.host);
    try std.testing.expectEqual(AddField.host_path, dialog.form.field);

    try std.testing.expectError(
        error.ExplicitHostUserActionRequired,
        dialog.handleKey(.shift_tab, .daemon_event, &rig.host),
    );
    try std.testing.expectEqual(Layer.add_form, dialog.layer);
    try std.testing.expectEqual(AddField.host_path, dialog.form.field);
}

test "REVIEW-BUG folders dialog ignores sidecar .perithek.yaml template links" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.createDirPath(std.testing.io, "inherited_dir");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.yaml",
        .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\nadditionalWorkspaces:\n  - path: /host/inherited\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".perithek.yaml",
        .data = "schemaVersion: \"1\"\ntemplate: \"team.yaml\"\n",
    });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    var dialog = try FoldersDialog.init(allocator, std.testing.io, "demo", .{
        .local_path = local_path,
        .templates_dir = templates_dir,
    });
    defer dialog.deinit();
    try dialog.refresh();
    try std.testing.expectEqual(@as(usize, 1), dialog.inherited_mounts.len);
}
