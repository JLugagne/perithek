const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");
const tui = @import("tui");
const vaxis = @import("vaxis");
const manager = @import("manager.zig");

/// Normalized key input for the Skills dialog state machine.
pub const Key = union(enum) {
    up,
    down,
    left,
    right,
    page_up,
    page_down,
    tab,
    shift_tab,
    escape,
    enter,
    backspace,
    char: u8,
};

/// Nested modal layer inside the Skills dialog.
pub const Layer = enum { root, add_form, confirm_import, confirm_delete };

/// Focused field inside the Add from Git form.
pub const AddField = enum { repository, skills_filter, overwrite };

/// Explicit error set for the Skills dialog.
pub const Error = manager.Error || error{ExplicitHostUserActionRequired};

/// Fixed-capacity Add from Git form state.
pub const AddForm = struct {
    field: AddField = .repository,
    repo_buf: [512]u8 = @splat(0),
    repo_len: usize = 0,
    filter_buf: [512]u8 = @splat(0),
    filter_len: usize = 0,
    overwrite: bool = false,
    overflowed_field: ?AddField = null,

    pub fn repository(self: *const AddForm) []const u8 {
        return self.repo_buf[0..self.repo_len];
    }

    pub fn skillsFilter(self: *const AddForm) []const u8 {
        return self.filter_buf[0..self.filter_len];
    }

    pub fn reset(self: *AddForm) void {
        self.field = .repository;
        @memset(&self.repo_buf, 0);
        self.repo_len = 0;
        @memset(&self.filter_buf, 0);
        self.filter_len = 0;
        self.overwrite = false;
        self.overflowed_field = null;
    }

    pub fn advanceField(self: *AddForm) void {
        self.field = switch (self.field) {
            .repository => .skills_filter,
            .skills_filter => .overwrite,
            .overwrite => .repository,
        };
    }

    pub fn retreatField(self: *AddForm) void {
        self.field = switch (self.field) {
            .repository => .overwrite,
            .skills_filter => .repository,
            .overwrite => .skills_filter,
        };
    }

    pub fn toggleOverwrite(self: *AddForm) void {
        self.overwrite = !self.overwrite;
    }

    pub fn appendChar(self: *AddForm, ch: u8) error{TooLong}!void {
        if (ch < 0x20 or ch > 0x7e) return;
        switch (self.field) {
            .repository => {
                if (self.repo_len >= self.repo_buf.len) {
                    self.overflowed_field = .repository;
                    return error.TooLong;
                }
                self.repo_buf[self.repo_len] = ch;
                self.repo_len += 1;
            },
            .skills_filter => {
                if (self.filter_len >= self.filter_buf.len) {
                    self.overflowed_field = .skills_filter;
                    return error.TooLong;
                }
                self.filter_buf[self.filter_len] = ch;
                self.filter_len += 1;
            },
            .overwrite => {},
        }
    }

    pub fn backspace(self: *AddForm) void {
        if (self.overflowed_field == self.field) self.overflowed_field = null;
        switch (self.field) {
            .repository => if (self.repo_len > 0) {
                self.repo_len -= 1;
                self.repo_buf[self.repo_len] = 0;
            },
            .skills_filter => if (self.filter_len > 0) {
                self.filter_len -= 1;
                self.filter_buf[self.filter_len] = 0;
            },
            .overwrite => {},
        }
    }
};

/// Dialog construction options.
pub const Options = struct {
    local_path: []const u8 = "./sbxenv.yaml",
    templates_dir: ?[]const u8 = null,
    sandbox_active: bool = true,
};

/// Shared skills store modal state machine (`SKL-MGT-001`).
/// @implements(SKL-MGT-001#76c1f38a)
/// @implements(SKL-IN-001#c18b9e83)
/// @implements(SKL-MGT-001.I2#46c6cc3f)
/// @implements(SKL-MGT-001.I3#e0fd2f3c)
/// @implements(SKL-MGT-001.I4#bd933b10)
/// @implements(SKL-MGT-001.I7#25809b26)
/// @implements(SKL-MGT-001.I8#4eb66364)
pub const SkillsDialog = struct {
    allocator: std.mem.Allocator,
    manager: manager.Manager,
    selected: usize = 0,
    layer: Layer = .root,
    form: AddForm = .{},
    pending_delete_skill: ?[]u8 = null,
    pending_import_preview: ?[]u8 = null,
    error_text: ?[]u8 = null,
    notice_text: ?[]u8 = null,
    success_text: ?[]u8 = null,
    loading: tui.loader.Display = .{},
    sandbox_active: bool = true,
    visible_rows: usize = 8,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, options: Options) Error!SkillsDialog {
        const mgr = manager.Manager.init(allocator, io, .{
            .local_path = options.local_path,
            .templates_dir = options.templates_dir,
        }) catch |err| return mapManagerError(err);
        return .{
            .allocator = allocator,
            .manager = mgr,
            .sandbox_active = options.sandbox_active,
        };
    }

    pub fn deinit(self: *SkillsDialog) void {
        self.clearPendingDelete();
        self.clearPendingImport();
        self.clearFeedback();
        self.manager.deinit();
        self.* = undefined;
    }

    fn mapManagerError(err: manager.Error) Error {
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidLocalPath => error.InvalidLocalPath,
            error.InvalidSkillName => error.InvalidSkillName,
            error.InvalidRepository => error.InvalidRepository,
            error.InvalidFilter => error.InvalidFilter,
            error.BackendFailed => error.BackendFailed,
        };
    }

    pub fn clearFeedback(self: *SkillsDialog) void {
        if (self.error_text) |text| self.allocator.free(text);
        if (self.notice_text) |text| self.allocator.free(text);
        if (self.success_text) |text| self.allocator.free(text);
        self.error_text = null;
        self.notice_text = null;
        self.success_text = null;
    }

    fn clearError(self: *SkillsDialog) void {
        if (self.error_text) |text| self.allocator.free(text);
        self.error_text = null;
    }

    fn clearNotice(self: *SkillsDialog) void {
        if (self.notice_text) |text| self.allocator.free(text);
        self.notice_text = null;
    }

    fn clearSuccess(self: *SkillsDialog) void {
        if (self.success_text) |text| self.allocator.free(text);
        self.success_text = null;
    }

    fn clearPendingDelete(self: *SkillsDialog) void {
        if (self.pending_delete_skill) |text| self.allocator.free(text);
        self.pending_delete_skill = null;
    }

    fn clearPendingImport(self: *SkillsDialog) void {
        if (self.pending_import_preview) |text| self.allocator.free(text);
        self.pending_import_preview = null;
    }

    pub fn setError(self: *SkillsDialog, text: []const u8) Error!void {
        const clean = security.display.sanitizeUiText(self.allocator, text) catch return error.OutOfMemory;
        if (self.error_text) |old| self.allocator.free(old);
        self.error_text = clean;
        self.clearNotice();
        self.clearSuccess();
    }

    fn setErrorFmt(self: *SkillsDialog, comptime fmt: []const u8, args: anytype) Error!void {
        const raw = std.fmt.allocPrint(self.allocator, fmt, args) catch return error.OutOfMemory;
        defer self.allocator.free(raw);
        try self.setError(raw);
    }

    pub fn setNotice(self: *SkillsDialog, text: []const u8) Error!void {
        const clean = security.display.sanitizeUiText(self.allocator, text) catch return error.OutOfMemory;
        if (self.notice_text) |old| self.allocator.free(old);
        self.notice_text = clean;
        self.clearError();
        self.clearSuccess();
    }

    fn setNoticeFmt(self: *SkillsDialog, comptime fmt: []const u8, args: anytype) Error!void {
        const raw = std.fmt.allocPrint(self.allocator, fmt, args) catch return error.OutOfMemory;
        defer self.allocator.free(raw);
        try self.setNotice(raw);
    }

    pub fn setSuccess(self: *SkillsDialog, text: []const u8) Error!void {
        const clean = security.display.sanitizeUiText(self.allocator, text) catch return error.OutOfMemory;
        if (self.success_text) |old| self.allocator.free(old);
        self.success_text = clean;
        self.clearError();
        self.clearNotice();
    }

    pub fn setSuccessFmt(self: *SkillsDialog, comptime fmt: []const u8, args: anytype) Error!void {
        const raw = std.fmt.allocPrint(self.allocator, fmt, args) catch return error.OutOfMemory;
        defer self.allocator.free(raw);
        try self.setSuccess(raw);
    }

    fn setManagerError(self: *SkillsDialog, err: manager.Error) Error!void {
        const detail = self.manager.lastErrorMessage();
        if (detail.len > 0) {
            try self.setError(detail);
        } else {
            try self.setError(manager.Manager.errorMessage(err));
        }
    }

    pub fn count(self: *const SkillsDialog) usize {
        return self.manager.count();
    }

    pub fn skillAt(self: *const SkillsDialog, index: usize) ?[]const u8 {
        return self.manager.skillAt(index);
    }

    pub fn selectedSkill(self: *const SkillsDialog) ?[]const u8 {
        return self.manager.skillAt(self.selected);
    }

    pub fn selectedIndex(self: *const SkillsDialog) usize {
        return self.selected;
    }

    pub fn storePath(self: *const SkillsDialog) []const u8 {
        return self.manager.storePath();
    }

    pub fn mode(self: *const SkillsDialog) manager.SkillsMode {
        return self.manager.mode();
    }

    pub fn inlineError(self: *const SkillsDialog) ?[]const u8 {
        return self.error_text;
    }

    pub fn notice(self: *const SkillsDialog) ?[]const u8 {
        return self.notice_text;
    }

    pub fn success(self: *const SkillsDialog) ?[]const u8 {
        return self.success_text;
    }

    pub fn pageSize(self: *const SkillsDialog) usize {
        if (self.visible_rows <= 1) return 1;
        return self.visible_rows - 1;
    }

    fn clampSelected(self: *SkillsDialog) void {
        const total = self.manager.count();
        if (total == 0) {
            self.selected = 0;
        } else if (self.selected >= total) {
            self.selected = total - 1;
        }
    }

    pub fn refreshFromBackend(self: *SkillsDialog, backend: sandbox.backend.SbxBackend) Error!void {
        self.clearError();
        self.clearNotice();
        self.clearPendingDelete();
        self.clearPendingImport();
        if (self.layer != .add_form) self.layer = .root;
        self.manager.refreshFromBackend(backend) catch |err| {
            const mapped = mapManagerError(err);
            if (mapped == error.OutOfMemory) return error.OutOfMemory;
            try self.setManagerError(err);
            return mapped;
        };
        self.clampSelected();
    }

    pub fn loadFromBackend(self: *SkillsDialog, backend: sandbox.backend.SbxBackend) Error!void {
        try self.refreshFromBackend(backend);
    }

    fn reloadAfterMutation(self: *SkillsDialog, backend: sandbox.backend.SbxBackend) Error!bool {
        self.manager.refreshFromBackend(backend) catch |err| {
            const mapped = mapManagerError(err);
            if (mapped == error.OutOfMemory) return error.OutOfMemory;
            try self.setManagerError(err);
            return false;
        };
        self.clampSelected();
        return true;
    }

    pub fn openAddForm(self: *SkillsDialog) void {
        self.clearFeedback();
        self.clearPendingDelete();
        self.clearPendingImport();
        self.form.reset();
        self.layer = .add_form;
    }

    pub fn validateAddInputs(self: *SkillsDialog) bool {
        self.manager.validateAddInputs(self.form.repository(), self.form.skillsFilter()) catch |err| {
            switch (err) {
                error.InvalidRepository => self.setError("invalid repository") catch |log_err| security.log.warn("failed to show skills error", log_err),
                error.InvalidSkillName => self.setError("invalid skill name") catch |log_err| security.log.warn("failed to show skills error", log_err),
                error.InvalidFilter => self.setError("invalid filter") catch |log_err| security.log.warn("failed to show skills error", log_err),
                else => self.setManagerError(err) catch |log_err| security.log.warn("failed to show skills error", log_err),
            }
            return false;
        };
        return true;
    }

    fn openImportPreview(self: *SkillsDialog, backend: sandbox.backend.SbxBackend) Error!void {
        self.clearFeedback();
        self.clearPendingDelete();
        self.clearPendingImport();
        const preview = self.manager.importPreview(backend) catch |err| {
            const mapped = mapManagerError(err);
            if (mapped == error.OutOfMemory) return error.OutOfMemory;
            try self.setManagerError(err);
            self.layer = .root;
            return;
        };
        self.pending_import_preview = preview;
        self.layer = .confirm_import;
    }

    fn openDeleteConfirm(self: *SkillsDialog) Error!void {
        self.clearError();
        const skill = self.selectedSkill() orelse return;
        security.input.validateSkillName(skill) catch {
            try self.setError("invalid skill name");
            return;
        };
        const owned = self.allocator.dupe(u8, skill) catch return error.OutOfMemory;
        self.clearPendingDelete();
        self.pending_delete_skill = owned;
        self.layer = .confirm_delete;
    }

    fn emitAddSuccess(self: *SkillsDialog, repository: []const u8) Error!void {
        if (self.sandbox_active) {
            try self.setSuccessFmt("\u{2713} Installed skills from {s}; new entries link into active sandboxes on next start", .{repository});
        } else {
            try self.setSuccessFmt("\u{2713} Installed skills from {s}", .{repository});
        }
    }

    fn emitImportSuccess(self: *SkillsDialog) Error!void {
        if (self.sandbox_active) {
            try self.setSuccess("\u{2713} Imported local agent skills; new entries link into active sandboxes on next start");
        } else {
            try self.setSuccess("\u{2713} Imported local agent skills");
        }
    }

    fn submitAdd(self: *SkillsDialog, backend: sandbox.backend.SbxBackend) Error!void {
        if (self.form.overflowed_field != null) {
            try self.setError("input exceeds maximum length");
            return;
        }
        self.clearError();
        self.clearNotice();
        const repository = self.form.repository();
        const filter = self.form.skillsFilter();
        const force = self.form.overwrite;
        self.manager.addFromGit(backend, repository, filter, force) catch |err| {
            const mapped = mapManagerError(err);
            if (mapped == error.OutOfMemory) return error.OutOfMemory;
            try self.setManagerError(err);
            return;
        };
        const repo_copy = self.allocator.dupe(u8, repository) catch return error.OutOfMemory;
        defer self.allocator.free(repo_copy);
        self.form.reset();
        self.clearPendingDelete();
        self.layer = .root;
        if (!try self.reloadAfterMutation(backend)) return;
        try self.emitAddSuccess(repo_copy);
    }

    fn executeImport(self: *SkillsDialog, backend: sandbox.backend.SbxBackend, force: bool) Error!void {
        self.clearError();
        self.clearNotice();
        self.manager.importLocal(backend, force) catch |err| {
            const mapped = mapManagerError(err);
            if (mapped == error.OutOfMemory) return error.OutOfMemory;
            self.clearPendingImport();
            self.layer = .root;
            try self.setManagerError(err);
            return;
        };
        self.clearPendingImport();
        self.layer = .root;
        if (!try self.reloadAfterMutation(backend)) return;
        try self.emitImportSuccess();
    }

    fn updateOne(self: *SkillsDialog, backend: sandbox.backend.SbxBackend, skill_name: []const u8) Error!void {
        self.clearError();
        self.clearNotice();
        const owned = self.allocator.dupe(u8, skill_name) catch return error.OutOfMemory;
        defer self.allocator.free(owned);
        self.manager.updateSkills(backend, owned) catch |err| {
            const mapped = mapManagerError(err);
            if (mapped == error.OutOfMemory) return error.OutOfMemory;
            try self.setManagerError(err);
            return;
        };
        if (!try self.reloadAfterMutation(backend)) return;
        try self.setSuccessFmt("\u{2713} Updated skill '{s}'", .{owned});
    }

    fn updateAll(self: *SkillsDialog, backend: sandbox.backend.SbxBackend) Error!void {
        self.clearError();
        self.clearNotice();
        self.manager.updateSkills(backend, null) catch |err| {
            const mapped = mapManagerError(err);
            if (mapped == error.OutOfMemory) return error.OutOfMemory;
            try self.setManagerError(err);
            return;
        };
        if (!try self.reloadAfterMutation(backend)) return;
        try self.setSuccess("\u{2713} Updated repository skills");
    }

    fn executeRemove(self: *SkillsDialog, backend: sandbox.backend.SbxBackend) Error!void {
        const skill = self.pending_delete_skill orelse {
            self.layer = .root;
            return;
        };
        self.clearError();
        self.clearNotice();
        const owned = self.allocator.dupe(u8, skill) catch return error.OutOfMemory;
        defer self.allocator.free(owned);
        self.manager.removeSkill(backend, owned) catch |err| {
            const mapped = mapManagerError(err);
            if (mapped == error.OutOfMemory) return error.OutOfMemory;
            self.clearPendingDelete();
            self.layer = .root;
            try self.setManagerError(err);
            return;
        };
        self.clearPendingDelete();
        self.layer = .root;
        if (!try self.reloadAfterMutation(backend)) return;
        try self.setSuccessFmt("\u{2713} Removed skill '{s}'; removal is immediate", .{owned});
    }

    fn moveBy(self: *SkillsDialog, delta: i64) void {
        if (self.manager.count() == 0) {
            self.selected = 0;
            return;
        }
        const last: i64 = @intCast(self.manager.count() - 1);
        const cur: i64 = @intCast(self.selected);
        self.selected = @intCast(std.math.clamp(cur + delta, 0, last));
    }

    fn handleRootKey(self: *SkillsDialog, key: Key, backend: sandbox.backend.SbxBackend) Error!void {
        switch (key) {
            .up => {
                self.moveBy(-1);
                self.clearError();
            },
            .down => {
                self.moveBy(1);
                self.clearError();
            },
            .page_up => {
                self.moveBy(-@as(i64, @intCast(self.pageSize())));
                self.clearError();
            },
            .page_down => {
                self.moveBy(@as(i64, @intCast(self.pageSize())));
                self.clearError();
            },
            .char => |ch| switch (ch) {
                'k' => {
                    self.moveBy(-1);
                    self.clearError();
                },
                'j' => {
                    self.moveBy(1);
                    self.clearError();
                },
                'a' => self.openAddForm(),
                'i' => try self.openImportPreview(backend),
                'u' => {
                    if (self.selectedSkill()) |skill| try self.updateOne(backend, skill);
                },
                'U' => try self.updateAll(backend),
                'd' => try self.openDeleteConfirm(),
                'r' => {
                    self.refreshFromBackend(backend) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => {},
                    };
                },
                else => {},
            },
            .escape, .enter, .tab, .shift_tab, .left, .right, .backspace => {},
        }
    }

    fn handleAddFormKey(self: *SkillsDialog, key: Key, backend: sandbox.backend.SbxBackend) Error!void {
        switch (key) {
            .escape => self.cancelSublayer(),
            .up => self.form.retreatField(),
            .tab, .down => self.form.advanceField(),
            .shift_tab => self.form.retreatField(),
            .backspace => self.form.backspace(),
            .enter => try self.submitAdd(backend),
            .char => |ch| {
                if (self.form.field == .overwrite) {
                    if (ch == ' ' or ch == 'x' or ch == 'X') self.form.toggleOverwrite();
                } else {
                    self.form.appendChar(ch) catch |err| switch (err) {
                        error.TooLong => try self.setError("input exceeds maximum length"),
                    };
                }
            },
            .page_up, .page_down, .left, .right => {},
        }
    }

    fn handleImportConfirmKey(self: *SkillsDialog, key: Key, backend: sandbox.backend.SbxBackend) Error!void {
        const confirm = switch (key) {
            .enter => ConfirmImport{ .force = false },
            .escape => null,
            .char => |ch| switch (ch) {
                'y', 'Y' => ConfirmImport{ .force = false },
                'f', 'F' => ConfirmImport{ .force = true },
                'n', 'N' => null,
                else => ConfirmImport{ .noop = true },
            },
            else => ConfirmImport{ .noop = true },
        };
        if (confirm) |choice| {
            if (choice.noop) return;
            try self.executeImport(backend, choice.force);
        } else {
            self.cancelSublayer();
        }
    }

    const ConfirmImport = struct {
        force: bool = false,
        noop: bool = false,
    };

    fn handleDeleteConfirmKey(self: *SkillsDialog, key: Key, backend: sandbox.backend.SbxBackend) Error!void {
        switch (key) {
            .enter => try self.executeRemove(backend),
            .escape => self.cancelSublayer(),
            .char => |ch| switch (ch) {
                'y', 'Y' => try self.executeRemove(backend),
                'n', 'N' => self.cancelSublayer(),
                else => {},
            },
            .up, .down, .left, .right, .tab, .shift_tab, .backspace, .page_up, .page_down => {},
        }
    }

    /// Handle one normalized key. Rejects non-host origins before any mutation.
    /// @implements(SKL-MGT-001.I7#25809b26)
    /// @implements(SEC-AUT-001.I1#84559aa1)
    /// @implements(TUI-NAV-001.I8#020bb9bb)
    pub fn handleKey(
        self: *SkillsDialog,
        key: Key,
        origin: security.authz.Origin,
        backend: sandbox.backend.SbxBackend,
    ) Error!void {
        if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
        switch (self.layer) {
            .root => try self.handleRootKey(key, backend),
            .add_form => try self.handleAddFormKey(key, backend),
            .confirm_import => try self.handleImportConfirmKey(key, backend),
            .confirm_delete => try self.handleDeleteConfirmKey(key, backend),
        }
    }

    /// Paste printable text into the active Add form after host-user authorization.
    /// @implements(SEC-AUT-001.I1#84559aa1)
    pub fn handlePaste(self: *SkillsDialog, text: []const u8, origin: security.authz.Origin) Error!void {
        if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
        if (self.layer != .add_form) return;
        if (self.form.field == .overwrite) return;
        for (text) |ch| {
            if (ch < 0x20 or ch > 0x7e) continue;
            self.form.appendChar(ch) catch |err| switch (err) {
                error.TooLong => {
                    try self.setError("input exceeds maximum length");
                    return;
                },
            };
        }
    }

    /// Cancel the active sub-form or confirmation.
    pub fn cancelSublayer(self: *SkillsDialog) void {
        self.clearPendingDelete();
        self.clearPendingImport();
        self.form.reset();
        self.clearFeedback();
        self.layer = .root;
    }

    /// Close the modal and reset transient state.
    pub fn close(self: *SkillsDialog) void {
        self.cancelSublayer();
        self.selected = 0;
    }
};

/// `vaxis` renderer for the Skills dialog with a persistent frame arena and
/// active `Theme` tokens (`SKL-MGT-001.I2`, `I7`, `I8`).
/// @implements(SEC-DSP-001.I1#537d2660)
pub const SkillsDialogRenderer = struct {
    arena: std.heap.ArenaAllocator,

    pub fn init(allocator: std.mem.Allocator) SkillsDialogRenderer {
        return .{ .arena = std.heap.ArenaAllocator.init(allocator) };
    }

    pub fn deinit(self: *SkillsDialogRenderer) void {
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

    fn fillRow(win: vaxis.Window, row: u16, col_start: u16, col_end: u16, fg: tui.tokens.Rgb, bg: tui.tokens.Rgb) void {
        if (row >= win.height) return;
        var col: u16 = col_start;
        while (col < col_end and col < win.width) : (col += 1) {
            win.writeCell(col, row, .{
                .char = .{ .grapheme = " ", .width = 1 },
                .style = .{ .fg = fg.toVaxis(), .bg = bg.toVaxis() },
            });
        }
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

    /// Draw the Skills dialog into `win` with a persistent frame arena.
    pub fn drawIntoWindow(self: *SkillsDialogRenderer, win: vaxis.Window, dialog: *SkillsDialog) Error!void {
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
        const is_danger = dialog.layer == .confirm_delete;
        const boundary = if (is_danger) theme.border_danger else theme.border_dialog;
        drawBorder(win, boundary, bg);
        if (win.width < 8 or win.height < 4) return;

        const inner_x: u16 = 2;
        const inner_w: u16 = win.width - 4;
        if (inner_w == 0) return;
        switch (dialog.layer) {
            .root => try self.drawRoot(win, arena, dialog, inner_x, inner_w, theme, bg),
            .add_form => try self.drawAddForm(win, arena, dialog, inner_x, inner_w, theme, bg),
            .confirm_import => try self.drawImportConfirm(win, arena, dialog, inner_x, inner_w, theme, bg),
            .confirm_delete => try self.drawDeleteConfirm(win, arena, dialog, inner_x, inner_w, theme, bg),
        }
    }

    fn drawStatusLine(
        self: *SkillsDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *const SkillsDialog,
        row: u16,
        col: u16,
        max_cols: u16,
        theme: tui.tokens.Theme,
        bg: tui.tokens.Rgb,
    ) Error!void {
        _ = self;
        if (dialog.inlineError()) |text| {
            const clean = try cleanField(arena, text);
            _ = drawCleanText(win, col, row, clean, max_cols, theme.danger, bg, true);
        } else if (dialog.notice()) |text| {
            const clean = try cleanField(arena, text);
            _ = drawCleanText(win, col, row, clean, max_cols, theme.warning, bg, false);
        } else if (dialog.loading.message()) |text| {
            const clean = try cleanField(arena, text);
            const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), clean }) catch return error.OutOfMemory;
            _ = drawCleanText(win, col, row, line, max_cols, theme.accent, bg, true);
        } else if (dialog.success()) |text| {
            const clean = try cleanField(arena, text);
            _ = drawCleanText(win, col, row, clean, max_cols, theme.success, bg, true);
        }
    }

    fn drawRoot(
        self: *SkillsDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *SkillsDialog,
        inner_x: u16,
        inner_w: u16,
        theme: tui.tokens.Theme,
        bg: tui.tokens.Rgb,
    ) Error!void {
        const fg = theme.text_primary;
        const secondary = theme.text_secondary;
        const has_status = win.height >= 7;
        const has_footer = win.height >= 6;
        const content_top: u16 = 4;
        const content_bottom: u16 = if (has_status) win.height - 3 else if (has_footer) win.height - 2 else win.height - 1;

        _ = drawCleanText(win, inner_x, 1, "Skills Store", inner_w, fg, bg, true);
        const clean_store = try cleanField(arena, dialog.storePath());
        const header = std.fmt.allocPrint(arena, "Mode: [{s}] (sbxenv.yaml)   Store: {s}", .{ dialog.mode().label(), clean_store }) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, 2, header, inner_w, secondary, bg, false);
        if (win.height > 3) {
            const divider = arena.alloc(u8, inner_w) catch return error.OutOfMemory;
            @memset(divider, '-');
            _ = drawCleanText(win, inner_x, 3, divider, inner_w, theme.border_subtle, bg, false);
        }
        if (content_top >= content_bottom) return;

        const content_rows: usize = content_bottom - content_top;
        const total = dialog.count();
        const wide = inner_w >= 60;
        const left_w: u16 = if (wide) @max(@as(u16, 24), @as(u16, @intCast((@as(usize, inner_w) * 44) / 100))) else inner_w;
        const right_x: u16 = inner_x + left_w + 1;
        const right_w: u16 = if (wide and inner_w > left_w + 2) inner_w - left_w - 2 else 0;

        if (wide and content_rows > 1) {
            // Vertical separator between list and preview panes.
            var sep_row: u16 = content_top;
            while (sep_row < content_bottom) : (sep_row += 1) {
                _ = drawCleanText(win, inner_x + left_w, sep_row, "\u{2502}", 1, theme.border_subtle, bg, false);
            }
        }

        // Left pane: Installed Skills (N) sorted list.
        const list_rows: usize = if (content_rows > 1) content_rows - 1 else 0;
        dialog.visible_rows = if (list_rows > 0) list_rows else 1;
        const start = scrollStart(dialog.selected, total, list_rows);
        const list_title = if (total > list_rows and list_rows > 0) blk: {
            const end = @min(start + list_rows, total);
            break :blk std.fmt.allocPrint(arena, "Installed Skills ({d})  {d}-{d}/{d}", .{ total, start + 1, end, total }) catch return error.OutOfMemory;
        } else std.fmt.allocPrint(arena, "Installed Skills ({d})", .{total}) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, content_top, list_title, left_w, fg, bg, true);

        const list_top = content_top + 1;
        if (list_rows == 0) return;
        if (total == 0) {
            if (dialog.loading.message()) |msg| {
                const clean = try cleanField(arena, msg);
                const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), clean }) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, list_top, line, left_w, theme.accent, bg, true);
            } else {
                _ = drawCleanText(win, inner_x, list_top, "(no installed skills)", left_w, secondary, bg, false);
            }
        } else {
            const visible = @min(list_rows, total - start);
            for (0..visible) |offset| {
                const index = start + offset;
                const skill = dialog.skillAt(index) orelse continue;
                const selected = index == dialog.selected;
                const row: u16 = list_top + @as(u16, @intCast(offset));
                const row_bg = if (selected) theme.surface_selection else bg;
                if (selected) {
                    fillRow(win, row, inner_x, inner_x + left_w, fg, row_bg);
                }
                const clean_name = try cleanField(arena, skill);
                const line = std.fmt.allocPrint(arena, "{s}{s}", .{
                    if (selected) "\u{25B8} " else "  ",
                    clean_name,
                }) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, row, line, left_w, if (selected) fg else secondary, row_bg, selected);
            }
        }

        // Right pane: read-only SKILL.md metadata preview + next-start note.
        if (wide and right_w > 4 and content_rows > 1) {
            _ = drawCleanText(win, right_x, content_top, "Preview (SKILL.md \u{00B7} read-only)", right_w, fg, bg, true);
            const preview_available_rows: usize = if (list_rows > 4) list_rows - 4 else 0;
            var preview_lines_drawn: usize = 0;
            if (dialog.selectedSkill()) |skill| {
                const maybe_preview = dialog.manager.readPreview(arena, skill) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                };
                if (maybe_preview) |preview| {
                    var lines = std.mem.splitScalar(u8, preview, '\n');
                    while (lines.next()) |raw_line| {
                        if (preview_lines_drawn >= preview_available_rows) break;
                        const line = std.mem.trimEnd(u8, raw_line, "\r");
                        const row: u16 = list_top + @as(u16, @intCast(preview_lines_drawn));
                        _ = drawCleanText(win, right_x, row, line, right_w, fg, bg, false);
                        preview_lines_drawn += 1;
                    }
                } else if (preview_available_rows > 0) {
                    _ = drawCleanText(win, right_x, list_top, "(no readable SKILL.md preview)", right_w, secondary, bg, false);
                }
            } else if (preview_available_rows > 0) {
                _ = drawCleanText(win, right_x, list_top, "(select a skill)", right_w, secondary, bg, false);
            }
            if (list_rows >= 3) {
                const note_row: u16 = content_bottom - 3;
                _ = drawCleanText(
                    win,
                    right_x,
                    note_row,
                    "Note: New/imported skills link into running sandboxes on next start.",
                    right_w,
                    theme.warning,
                    bg,
                    false,
                );
                _ = drawCleanText(
                    win,
                    right_x,
                    note_row + 1,
                    "Removals are immediate.",
                    right_w,
                    secondary,
                    bg,
                    false,
                );
            }
        }

        if (has_status) {
            try self.drawStatusLine(win, arena, dialog, win.height - 3, inner_x, inner_w, theme, bg);
        }
        if (has_footer) {
            const footer_text = if (dialog.loading.isActive())
                "Processing...  Esc close"
            else
                "a add (git) \u{00B7} i import \u{00B7} u/U update \u{00B7} d remove \u{00B7} r refresh \u{00B7} Esc close";
            _ = drawCleanText(win, inner_x, win.height - 2, footer_text, inner_w, secondary, bg, false);
        }
    }

    fn drawAddForm(
        self: *SkillsDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *const SkillsDialog,
        inner_x: u16,
        inner_w: u16,
        theme: tui.tokens.Theme,
        bg: tui.tokens.Rgb,
    ) Error!void {
        const fg = theme.text_primary;
        const secondary = theme.text_secondary;
        _ = drawCleanText(win, inner_x, 1, "Add from Git Repository", inner_w, fg, bg, true);
        if (win.height < 6) return;
        const clean_repo = try cleanField(arena, dialog.form.repository());
        const repo_line = std.fmt.allocPrint(arena, "{s}Repository: {s}", .{
            if (dialog.form.field == .repository) "> " else "  ",
            clean_repo,
        }) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, 2, repo_line, inner_w, fg, bg, dialog.form.field == .repository);

        const clean_filter = try cleanField(arena, dialog.form.skillsFilter());
        const filter_line = std.fmt.allocPrint(arena, "{s}Skills filter (comma-separated, empty = all): {s}", .{
            if (dialog.form.field == .skills_filter) "> " else "  ",
            clean_filter,
        }) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, 3, filter_line, inner_w, fg, bg, dialog.form.field == .skills_filter);

        const check = if (dialog.form.overwrite) "[x]" else "[ ]";
        const overwrite_line = std.fmt.allocPrint(arena, "{s}{s} Overwrite existing (--force)", .{
            if (dialog.form.field == .overwrite) "> " else "  ",
            check,
        }) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, 4, overwrite_line, inner_w, if (dialog.form.overwrite) theme.warning else fg, bg, dialog.form.field == .overwrite);

        if (win.height >= 7) {
            try self.drawStatusLine(win, arena, dialog, win.height - 3, inner_x, inner_w, theme, bg);
        }
        const footer_text = if (dialog.loading.isActive())
            "Processing...  Esc cancel"
        else
            "Tab/Shift+Tab field \u{00B7} Space overwrite \u{00B7} Enter add \u{00B7} Esc cancel";
        _ = drawCleanText(win, inner_x, win.height - 2, footer_text, inner_w, secondary, bg, false);
    }

    fn drawImportConfirm(
        self: *SkillsDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *const SkillsDialog,
        inner_x: u16,
        inner_w: u16,
        theme: tui.tokens.Theme,
        bg: tui.tokens.Rgb,
    ) Error!void {
        const fg = theme.text_primary;
        const secondary = theme.text_secondary;
        _ = drawCleanText(win, inner_x, 1, "Import Local Agent Skills", inner_w, fg, bg, true);
        if (win.height < 6) return;
        _ = drawCleanText(win, inner_x, 2, "Preview (sbx skills import --no-input --dry-run):", inner_w, secondary, bg, false);

        const status_row: u16 = if (win.height >= 7) win.height - 3 else win.height - 2;
        const preview_top: u16 = 3;
        const preview_rows: usize = if (status_row > preview_top) status_row - preview_top else 0;
        if (dialog.pending_import_preview) |preview| {
            var lines = std.mem.splitScalar(u8, preview, '\n');
            var drawn: usize = 0;
            var any = false;
            while (lines.next()) |raw_line| {
                if (drawn >= preview_rows) break;
                const line = std.mem.trimEnd(u8, raw_line, "\r");
                if (line.len == 0) continue;
                const clean = try cleanField(arena, line);
                _ = drawCleanText(win, inner_x, preview_top + @as(u16, @intCast(drawn)), clean, inner_w, fg, bg, false);
                drawn += 1;
                any = true;
            }
            if (!any and preview_rows > 0) {
                _ = drawCleanText(win, inner_x, preview_top, "(no local skills discovered)", inner_w, secondary, bg, false);
            }
        } else if (preview_rows > 0) {
            _ = drawCleanText(win, inner_x, preview_top, "(no preview available)", inner_w, secondary, bg, false);
        }
        if (win.height >= 7) {
            try self.drawStatusLine(win, arena, dialog, win.height - 3, inner_x, inner_w, theme, bg);
        }
        const footer_text = if (dialog.loading.isActive())
            "Processing...  Esc cancel"
        else
            "[y] Import  [f] Import with --force  [Esc] Cancel";
        _ = drawCleanText(win, inner_x, win.height - 2, footer_text, inner_w, theme.accent, bg, true);
    }

    fn drawDeleteConfirm(
        self: *SkillsDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *const SkillsDialog,
        inner_x: u16,
        inner_w: u16,
        theme: tui.tokens.Theme,
        bg: tui.tokens.Rgb,
    ) Error!void {
        _ = drawCleanText(win, inner_x, 1, "Remove Skill", inner_w, theme.danger, bg, true);
        if (win.height <= 4) return;
        const clean_skill = try cleanField(arena, dialog.pending_delete_skill orelse "");
        const line = std.fmt.allocPrint(arena, "Remove skill '{s}'?", .{clean_skill}) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, 2, line, inner_w, theme.text_primary, bg, false);
        _ = drawCleanText(win, inner_x, 3, "The link in running sandboxes stops resolving immediately.", inner_w, theme.danger, bg, false);
        if (win.height >= 7) {
            try self.drawStatusLine(win, arena, dialog, win.height - 3, inner_x, inner_w, theme, bg);
        }
        const footer_text = if (dialog.loading.isActive())
            "Processing...  Esc cancel"
        else
            "y/Enter confirm  Esc/n cancel";
        _ = drawCleanText(win, inner_x, win.height - 2, footer_text, inner_w, theme.danger, bg, true);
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
// Session integration: async jobs + live loader (`SKL-MGT-001.I6`, `I8`)
// ============================================================================

/// Session provider options captured by the composition root.
pub const SessionSkillsOptions = struct {
    io: std.Io,
    local_path: []const u8 = "./sbxenv.yaml",
    templates_dir: ?[]const u8 = null,
    sandbox_active: bool = true,
};

const SkillJobKind = enum { add, import_local, update, remove };

const SkillsJob = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    backend: sandbox.backend.SbxBackend,
    local_path: []u8,
    templates_dir: ?[]u8,
    sandbox_active: bool,
    progress: tui.loader.Progress = .{},
    done: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,
    detached: bool = false,
    task: Task,
    result: Result = .none,

    const Task = union(enum) {
        load,
        add: struct {
            repo: []u8,
            filter: []u8,
            force: bool,
        },
        import_preview,
        import_execute: bool,
        update: ?[]u8,
        remove: []u8,

        fn deinit(self: *Task, allocator: std.mem.Allocator) void {
            switch (self.*) {
                .load, .import_preview => {},
                .add => |*a| {
                    allocator.free(a.repo);
                    allocator.free(a.filter);
                },
                .import_execute => {},
                .update => |skill| if (skill) |value| allocator.free(value),
                .remove => |skill| allocator.free(skill),
            }
            self.* = .load;
        }
    };

    const Result = union(enum) {
        none,
        loaded: struct {
            list: ?sandbox.backend.SkillsList = null,
            err_msg: ?[]u8 = null,
            skills_mode: ?manager.SkillsMode = null,
        },
        preview: struct {
            text: ?[]u8 = null,
            err_msg: ?[]u8 = null,
            skills_mode: ?manager.SkillsMode = null,
        },
        mutated: struct {
            kind: SkillJobKind,
            list: ?sandbox.backend.SkillsList = null,
            err_msg: ?[]u8 = null,
            refresh_err_msg: ?[]u8 = null,
            skills_mode: ?manager.SkillsMode = null,
        },

        fn deinit(self: *Result, allocator: std.mem.Allocator) void {
            switch (self.*) {
                .none => {},
                .loaded => |*r| {
                    if (r.list) |*list| list.deinit(allocator);
                    if (r.err_msg) |m| allocator.free(m);
                },
                .preview => |*r| {
                    if (r.text) |t| allocator.free(t);
                    if (r.err_msg) |m| allocator.free(m);
                },
                .mutated => |*r| {
                    if (r.list) |*list| list.deinit(allocator);
                    if (r.err_msg) |m| allocator.free(m);
                    if (r.refresh_err_msg) |m| allocator.free(m);
                },
            }
            self.* = .none;
        }
    };

    fn deinit(self: *SkillsJob) void {
        if (self.thread) |thread| {
            thread.join();
            self.thread = null;
        }
        self.task.deinit(self.allocator);
        self.result.deinit(self.allocator);
        self.allocator.free(self.local_path);
        if (self.templates_dir) |tdir| self.allocator.free(tdir);
        self.allocator.destroy(self);
    }

    fn start(self: *SkillsJob) void {
        self.thread = std.Thread.spawn(.{}, workerEntry, .{self}) catch {
            workerEntry(self);
            return;
        };
    }

    fn extractError(allocator: std.mem.Allocator, mgr: *const manager.Manager, err: manager.Error) ?[]u8 {
        const detail = mgr.lastErrorMessage();
        const text = if (detail.len > 0) detail else manager.Manager.errorMessage(err);
        return allocator.dupe(u8, text) catch null;
    }

    fn initWorker(self: *SkillsJob) ?manager.Manager {
        return manager.Manager.init(self.allocator, self.io, .{
            .local_path = self.local_path,
            .templates_dir = self.templates_dir,
        }) catch |err| {
            const msg = self.allocator.dupe(u8, manager.Manager.errorMessage(err)) catch null;
            switch (self.task) {
                .load => self.result = .{ .loaded = .{ .err_msg = msg } },
                .import_preview => self.result = .{ .preview = .{ .err_msg = msg } },
                .add => self.result = .{ .mutated = .{ .kind = .add, .err_msg = msg } },
                .import_execute => self.result = .{ .mutated = .{ .kind = .import_local, .err_msg = msg } },
                .update => self.result = .{ .mutated = .{ .kind = .update, .err_msg = msg } },
                .remove => self.result = .{ .mutated = .{ .kind = .remove, .err_msg = msg } },
            }
            return null;
        };
    }

    fn workerEntry(self: *SkillsJob) void {
        defer self.done.store(true, .release);
        var mgr = self.initWorker() orelse return;
        defer mgr.deinit();

        switch (self.task) {
            .load => {
                self.progress.set("Loading shared skills...");
                if (mgr.refreshFromBackend(self.backend)) |_| {
                    self.result = .{ .loaded = .{ .list = mgr.takeList() } };
                } else |err| {
                    self.result = .{ .loaded = .{ .err_msg = extractError(self.allocator, &mgr, err) } };
                }
            },
            .add => |*a| {
                self.progress.setFmt("Adding skills from '{s}'...", .{a.repo});
                if (mgr.addFromGit(self.backend, a.repo, a.filter, a.force)) |_| {
                    self.progress.set("Refreshing skills...");
                    var list: ?sandbox.backend.SkillsList = null;
                    var refresh_err_msg: ?[]u8 = null;
                    if (mgr.refreshFromBackend(self.backend)) |_| {
                        list = mgr.takeList();
                    } else |err| {
                        refresh_err_msg = extractError(self.allocator, &mgr, err);
                    }
                    self.result = .{ .mutated = .{ .kind = .add, .list = list, .refresh_err_msg = refresh_err_msg } };
                } else |err| {
                    self.result = .{ .mutated = .{ .kind = .add, .err_msg = extractError(self.allocator, &mgr, err) } };
                }
            },
            .import_preview => {
                self.progress.set("Checking local agent skills...");
                if (mgr.importPreview(self.backend)) |text| {
                    self.result = .{ .preview = .{ .text = text } };
                } else |err| {
                    self.result = .{ .preview = .{ .err_msg = extractError(self.allocator, &mgr, err) } };
                }
            },
            .import_execute => |force| {
                self.progress.set("Importing local agent skills...");
                if (mgr.importLocal(self.backend, force)) |_| {
                    self.progress.set("Refreshing skills...");
                    var list: ?sandbox.backend.SkillsList = null;
                    var refresh_err_msg: ?[]u8 = null;
                    if (mgr.refreshFromBackend(self.backend)) |_| {
                        list = mgr.takeList();
                    } else |err| {
                        refresh_err_msg = extractError(self.allocator, &mgr, err);
                    }
                    self.result = .{ .mutated = .{ .kind = .import_local, .list = list, .refresh_err_msg = refresh_err_msg } };
                } else |err| {
                    self.result = .{ .mutated = .{ .kind = .import_local, .err_msg = extractError(self.allocator, &mgr, err) } };
                }
            },
            .update => |maybe_skill| {
                if (maybe_skill) |skill| {
                    self.progress.setFmt("Updating skill '{s}'...", .{skill});
                } else {
                    self.progress.set("Updating repository skills...");
                }
                if (mgr.updateSkills(self.backend, maybe_skill)) |_| {
                    self.progress.set("Refreshing skills...");
                    var list: ?sandbox.backend.SkillsList = null;
                    var refresh_err_msg: ?[]u8 = null;
                    if (mgr.refreshFromBackend(self.backend)) |_| {
                        list = mgr.takeList();
                    } else |err| {
                        refresh_err_msg = extractError(self.allocator, &mgr, err);
                    }
                    self.result = .{ .mutated = .{ .kind = .update, .list = list, .refresh_err_msg = refresh_err_msg } };
                } else |err| {
                    self.result = .{ .mutated = .{ .kind = .update, .err_msg = extractError(self.allocator, &mgr, err) } };
                }
            },
            .remove => |skill| {
                self.progress.setFmt("Removing skill '{s}'...", .{skill});
                if (mgr.removeSkill(self.backend, skill)) |_| {
                    self.progress.set("Refreshing skills...");
                    var list: ?sandbox.backend.SkillsList = null;
                    var refresh_err_msg: ?[]u8 = null;
                    if (mgr.refreshFromBackend(self.backend)) |_| {
                        list = mgr.takeList();
                    } else |err| {
                        refresh_err_msg = extractError(self.allocator, &mgr, err);
                    }
                    self.result = .{ .mutated = .{ .kind = .remove, .list = list, .refresh_err_msg = refresh_err_msg } };
                } else |err| {
                    self.result = .{ .mutated = .{ .kind = .remove, .err_msg = extractError(self.allocator, &mgr, err) } };
                }
            },
        }
        switch (self.result) {
            .loaded => |*r| r.skills_mode = mgr.mode(),
            .preview => |*r| r.skills_mode = mgr.mode(),
            .mutated => |*r| r.skills_mode = mgr.mode(),
            .none => {},
        }
    }
};

/// Session-scoped controller wiring the `[k]` Skills dialog into `tui.session`.
/// @implements(SKL-MGT-001.I6#b3851556)
/// @implements(SKL-MGT-001.I8#4eb66364)
/// @implements(SKL-IN-001#c18b9e83)
pub const SessionSkillsDialog = struct {
    io: std.Io,
    local_path_buf: [512]u8 = @splat(0),
    local_path_len: usize = 0,
    templates_dir_buf: [std.fs.max_path_bytes]u8 = @splat(0),
    templates_dir_len: usize = 0,
    has_templates_dir: bool = false,
    sandbox_active: bool = true,
    allocator: ?std.mem.Allocator = null,
    dialog: ?SkillsDialog = null,
    renderer: ?SkillsDialogRenderer = null,
    job: ?*SkillsJob = null,

    pub fn init(options: SessionSkillsOptions) SessionSkillsDialog {
        var self = SessionSkillsDialog{ .io = options.io, .sandbox_active = options.sandbox_active };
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

    /// Join and destroy any in-flight background worker thread cleanly.
    pub fn shutdown(self: *SessionSkillsDialog) void {
        if (self.job) |job| {
            job.deinit();
            self.job = null;
        }
        if (self.dialog) |*dialog| dialog.loading.clear();
    }

    pub fn deinit(self: *SessionSkillsDialog) void {
        self.shutdown();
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

    fn localPath(self: *const SessionSkillsDialog) []const u8 {
        return self.local_path_buf[0..self.local_path_len];
    }

    fn templatesDir(self: *const SessionSkillsDialog) ?[]const u8 {
        if (!self.has_templates_dir) return null;
        return self.templates_dir_buf[0..self.templates_dir_len];
    }

    fn allocatorFor(self: *SessionSkillsDialog, host: *tui.session.DialogHost) std.mem.Allocator {
        if (self.allocator == null) self.allocator = host.allocator;
        return host.allocator;
    }

    fn ensureDialog(self: *SessionSkillsDialog, host: *tui.session.DialogHost) Error!void {
        const alloc = self.allocatorFor(host);
        if (self.dialog == null) {
            const local_path = if (host.local_sbxenv_path.len > 0) host.local_sbxenv_path else self.localPath();
            const templates_dir = host.templates_dir orelse self.templatesDir();
            self.dialog = try SkillsDialog.init(alloc, self.io, .{
                .local_path = local_path,
                .templates_dir = templates_dir,
                .sandbox_active = self.sandbox_active,
            });
            if (self.renderer == null) self.renderer = SkillsDialogRenderer.init(alloc);
        }
    }

    fn spawnJob(self: *SessionSkillsDialog, host: *tui.session.DialogHost, task: SkillsJob.Task, initial_msg: []const u8) void {
        const alloc = self.allocatorFor(host);
        const dialog = if (self.dialog) |*d| d else {
            var owned = task;
            owned.deinit(alloc);
            return;
        };
        var owned_task = task;
        const job = alloc.create(SkillsJob) catch {
            owned_task.deinit(alloc);
            return;
        };
        const local_copy = alloc.dupe(u8, dialog.manager.local_path) catch {
            owned_task.deinit(alloc);
            alloc.destroy(job);
            return;
        };
        const tpl_copy: ?[]u8 = if (dialog.manager.templates_dir) |tdir|
            alloc.dupe(u8, tdir) catch {
                alloc.free(local_copy);
                owned_task.deinit(alloc);
                alloc.destroy(job);
                return;
            }
        else
            null;
        job.* = .{
            .allocator = alloc,
            .io = self.io,
            .backend = host.backend,
            .local_path = local_copy,
            .templates_dir = tpl_copy,
            .sandbox_active = dialog.sandbox_active,
            .task = owned_task,
        };
        job.progress.set(initial_msg);
        dialog.loading.set(initial_msg, tui.loader.frameForMs(host.now_ms));
        host.dialog_busy = true;
        self.job = job;
        job.start();
    }

    fn updateMenuCount(self: *SessionSkillsDialog, host: *tui.session.DialogHost) void {
        const dialog = if (self.dialog) |*d| d else return;
        var counts = host.menu_model.counts;
        counts.skills_count = @intCast(@min(dialog.count(), std.math.maxInt(u32)));
        host.menu_model.setCounts(counts);
    }

    fn finishJob(self: *SessionSkillsDialog, host: *tui.session.DialogHost, job: *SkillsJob) void {
        defer job.deinit();
        const dialog = if (self.dialog) |*d| d else return;
        dialog.loading.clear();

        const detached = job.detached;
        switch (job.result) {
            .none => {},
            .loaded => |*r| {
                if (r.skills_mode) |mode| dialog.manager.skills_mode = mode;
                if (r.list) |list| {
                    r.list = null;
                    dialog.manager.replaceList(list);
                    dialog.clampSelected();
                    self.updateMenuCount(host);
                }
                if (!detached) {
                    if (r.err_msg) |msg| {
                        dialog.setError(msg) catch |log_err| security.log.warn("failed to show skills error", log_err);
                    }
                }
            },
            .preview => |*r| {
                if (r.skills_mode) |mode| dialog.manager.skills_mode = mode;
                if (!detached) {
                    dialog.clearPendingImport();
                    if (r.text) |text| {
                        r.text = null;
                        dialog.pending_import_preview = text;
                        dialog.layer = .confirm_import;
                    } else if (r.err_msg) |msg| {
                        dialog.layer = .root;
                        dialog.setError(msg) catch |log_err| security.log.warn("failed to show skills error", log_err);
                    }
                }
            },
            .mutated => |*r| {
                if (r.skills_mode) |mode| dialog.manager.skills_mode = mode;
                if (r.list) |list| {
                    r.list = null;
                    dialog.manager.replaceList(list);
                    dialog.clampSelected();
                    self.updateMenuCount(host);
                }
                if (detached) return;
                if (r.err_msg) |msg| {
                    switch (r.kind) {
                        .add => {
                            // Keep the add form open with sanitized inline error.
                        },
                        .import_local => {
                            dialog.clearPendingImport();
                            dialog.layer = .root;
                        },
                        .update => {
                            dialog.layer = .root;
                        },
                        .remove => {
                            dialog.clearPendingDelete();
                            dialog.layer = .root;
                        },
                    }
                    dialog.setError(msg) catch |log_err| security.log.warn("failed to show skills error", log_err);
                } else {
                    const refresh_err = r.refresh_err_msg;
                    switch (r.kind) {
                        .add => {
                            const repo = switch (job.task) {
                                .add => |a| a.repo,
                                else => "",
                            };
                            dialog.form.reset();
                            dialog.clearPendingImport();
                            dialog.layer = .root;
                            if (refresh_err == null) dialog.emitAddSuccess(repo) catch |log_err| security.log.warn("failed to show skills add success", log_err);
                        },
                        .import_local => {
                            dialog.clearPendingImport();
                            dialog.clearPendingDelete();
                            dialog.layer = .root;
                            if (refresh_err == null) dialog.emitImportSuccess() catch |log_err| security.log.warn("failed to show skills import success", log_err);
                        },
                        .update => {
                            dialog.layer = .root;
                            if (refresh_err == null) {
                                switch (job.task) {
                                    .update => |maybe_skill| {
                                        if (maybe_skill) |skill| {
                                            dialog.setSuccessFmt("\u{2713} Updated skill '{s}'", .{skill}) catch |log_err| security.log.warn("failed to show skills update success", log_err);
                                        } else {
                                            dialog.setSuccess("\u{2713} Updated repository skills") catch |log_err| security.log.warn("failed to show skills update success", log_err);
                                        }
                                    },
                                    else => {},
                                }
                            }
                        },
                        .remove => {
                            const skill = switch (job.task) {
                                .remove => |value| value,
                                else => "",
                            };
                            dialog.clearPendingDelete();
                            dialog.layer = .root;
                            if (refresh_err == null) dialog.setSuccessFmt("\u{2713} Removed skill '{s}'; removal is immediate", .{skill}) catch |log_err| security.log.warn("failed to show skills removal success", log_err);
                        },
                    }
                    if (refresh_err) |msg| dialog.setError(msg) catch |log_err| security.log.warn("failed to show skills error", log_err);
                }
            },
        }
    }

    fn startAsyncLoad(self: *SessionSkillsDialog, host: *tui.session.DialogHost, initial_msg: []const u8) void {
        if (self.dialog) |*dialog| dialog.clearFeedback();
        self.spawnJob(host, .load, initial_msg);
    }

    fn startAsyncAdd(self: *SessionSkillsDialog, host: *tui.session.DialogHost, dialog: *SkillsDialog) void {
        const alloc = self.allocatorFor(host);
        if (!dialog.validateAddInputs()) return;
        const repo_copy = alloc.dupe(u8, dialog.form.repository()) catch return;
        const filter_copy = alloc.dupe(u8, dialog.form.skillsFilter()) catch {
            alloc.free(repo_copy);
            return;
        };
        const force = dialog.form.overwrite;
        dialog.clearFeedback();
        var msg_buf: [300]u8 = undefined;
        const msg = std.fmt.bufPrint(&msg_buf, "Adding skills from '{s}'...", .{repo_copy}) catch "Adding skills...";
        self.spawnJob(host, .{ .add = .{ .repo = repo_copy, .filter = filter_copy, .force = force } }, msg);
    }

    fn startAsyncImportPreview(self: *SessionSkillsDialog, host: *tui.session.DialogHost, dialog: *SkillsDialog) void {
        dialog.clearFeedback();
        dialog.clearPendingDelete();
        dialog.clearPendingImport();
        self.spawnJob(host, .import_preview, "Checking local agent skills...");
    }

    fn startAsyncImportExecute(self: *SessionSkillsDialog, host: *tui.session.DialogHost, dialog: *SkillsDialog, force: bool) void {
        dialog.clearError();
        dialog.clearNotice();
        self.spawnJob(host, .{ .import_execute = force }, "Importing local agent skills...");
    }

    fn startAsyncUpdate(self: *SessionSkillsDialog, host: *tui.session.DialogHost, dialog: *SkillsDialog, skill: ?[]const u8) void {
        dialog.clearError();
        if (skill) |value| {
            security.input.validateSkillName(value) catch {
                dialog.setError("invalid skill name") catch |log_err| security.log.warn("failed to show skills error", log_err);
                return;
            };
        }
        const alloc = self.allocatorFor(host);
        var maybe_copy: ?[]u8 = null;
        if (skill) |value| {
            maybe_copy = alloc.dupe(u8, value) catch return;
        }
        var msg_buf: [300]u8 = undefined;
        const msg = if (maybe_copy) |copy|
            (std.fmt.bufPrint(&msg_buf, "Updating skill '{s}'...", .{copy}) catch "Updating skill...")
        else
            "Updating repository skills...";
        dialog.clearFeedback();
        self.spawnJob(host, .{ .update = maybe_copy }, msg);
    }

    fn startAsyncRemove(self: *SessionSkillsDialog, host: *tui.session.DialogHost, dialog: *SkillsDialog) void {
        const alloc = self.allocatorFor(host);
        const skill = dialog.pending_delete_skill orelse return;
        const copy = alloc.dupe(u8, skill) catch return;
        dialog.clearError();
        dialog.clearNotice();
        var msg_buf: [300]u8 = undefined;
        const msg = std.fmt.bufPrint(&msg_buf, "Removing skill '{s}'...", .{copy}) catch "Removing skill...";
        self.spawnJob(host, .{ .remove = copy }, msg);
    }

    fn open(self: *SessionSkillsDialog, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        _ = kind;
        self.ensureDialog(host) catch return;
        if (self.dialog) |*dialog| {
            if (host.async_jobs) {
                if (self.job) |job| {
                    job.detached = false;
                    job.progress.syncToDisplay(&dialog.loading, host.now_ms);
                    host.dialog_busy = true;
                } else {
                    self.startAsyncLoad(host, "Loading shared skills...");
                }
            } else {
                dialog.loadFromBackend(host.backend) catch |log_err| security.log.warn("failed to refresh skills dialog", log_err);
                self.updateMenuCount(host);
            }
        }
    }

    fn close(self: *SessionSkillsDialog, kind: tui.focus.DialogKind) void {
        _ = kind;
        if (self.job) |job| job.detached = true;
        if (self.dialog) |*dialog| dialog.close();
    }

    fn key(self: *SessionSkillsDialog, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, vkey: vaxis.Key) void {
        _ = kind;
        if (self.job != null) return;
        self.ensureDialog(host) catch return;
        const mapped = mapKey(vkey) orelse return;
        if (self.dialog) |*dialog| {
            if (host.async_jobs) {
                switch (dialog.layer) {
                    .add_form => {
                        if (mapped == .enter) {
                            self.startAsyncAdd(host, dialog);
                            return;
                        }
                    },
                    .confirm_import => {
                        const choice: ?bool = switch (mapped) {
                            .enter => false,
                            .char => |ch| switch (ch) {
                                'y', 'Y' => false,
                                'f', 'F' => true,
                                else => null,
                            },
                            else => null,
                        };
                        if (choice) |force| {
                            self.startAsyncImportExecute(host, dialog, force);
                            return;
                        }
                    },
                    .confirm_delete => {
                        const confirmed = switch (mapped) {
                            .enter => true,
                            .char => |ch| ch == 'y' or ch == 'Y',
                            else => false,
                        };
                        if (confirmed) {
                            self.startAsyncRemove(host, dialog);
                            return;
                        }
                    },
                    .root => switch (mapped) {
                        .char => |ch| switch (ch) {
                            'i' => {
                                self.startAsyncImportPreview(host, dialog);
                                return;
                            },
                            'u' => {
                                if (dialog.selectedSkill()) |skill| {
                                    self.startAsyncUpdate(host, dialog, skill);
                                    return;
                                }
                            },
                            'U' => {
                                self.startAsyncUpdate(host, dialog, null);
                                return;
                            },
                            'r' => {
                                self.startAsyncLoad(host, "Loading shared skills...");
                                return;
                            },
                            else => {},
                        },
                        else => {},
                    },
                }
            }
            dialog.handleKey(mapped, .host_user_key, host.backend) catch |log_err| security.log.warn("failed to handle skills dialog key", log_err);
        }
    }

    fn paste(self: *SessionSkillsDialog, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, text: []const u8) void {
        _ = kind;
        if (self.job != null) return;
        self.ensureDialog(host) catch return;
        if (self.dialog) |*dialog| {
            dialog.handlePaste(text, .host_user_key) catch |log_err| security.log.warn("failed to handle skills dialog paste", log_err);
        }
    }

    fn tick(self: *SessionSkillsDialog, host: *tui.session.DialogHost) void {
        if (self.job) |job| {
            if (job.done.load(.acquire)) {
                self.job = null;
                self.finishJob(host, job);
                host.needs_redraw = true;
            } else {
                if (self.dialog) |*dialog| {
                    job.progress.syncToDisplay(&dialog.loading, host.now_ms);
                }
                host.dialog_busy = true;
            }
        }
    }

    fn draw(self: *SessionSkillsDialog, host: *tui.session.DialogHost, win: vaxis.Window, kind: tui.focus.DialogKind) bool {
        _ = kind;
        self.ensureDialog(host) catch return false;
        if (self.job) |job| {
            if (self.dialog) |*dialog| {
                job.progress.syncToDisplay(&dialog.loading, host.now_ms);
            }
            host.dialog_busy = true;
        }
        if (self.renderer) |*renderer| {
            if (self.dialog) |*dialog| {
                renderer.drawIntoWindow(win, dialog) catch |log_err| security.log.warn("failed to draw skills dialog", log_err);
                return true;
            }
        }
        return false;
    }

    fn layer(self: *SessionSkillsDialog, kind: tui.focus.DialogKind) tui.focus.DialogLayer {
        _ = kind;
        const dialog = if (self.dialog) |*d| d else return .root;
        return switch (dialog.layer) {
            .root => .root,
            .add_form => .sub_form,
            .confirm_import, .confirm_delete => .confirm,
        };
    }

    fn escapeSublayer(self: *SessionSkillsDialog, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        _ = host;
        _ = kind;
        if (self.job) |job| job.detached = true;
        if (self.dialog) |*dialog| dialog.cancelSublayer();
    }

    /// Build the vtable hook handed to the composition root's provider composite.
    pub fn provider(self: *SessionSkillsDialog) tui.session.DialogProvider {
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
        .tick = tickVtable,
        .shutdown = shutdownVtable,
    };

    fn openVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        const self: *SessionSkillsDialog = @ptrCast(@alignCast(ctx.?));
        self.open(host, kind);
    }
    fn closeVtable(ctx: ?*anyopaque, kind: tui.focus.DialogKind) void {
        const self: *SessionSkillsDialog = @ptrCast(@alignCast(ctx.?));
        self.close(kind);
    }
    fn keyVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, vkey: vaxis.Key) void {
        const self: *SessionSkillsDialog = @ptrCast(@alignCast(ctx.?));
        self.key(host, kind, vkey);
    }
    fn pasteVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, text: []const u8) void {
        const self: *SessionSkillsDialog = @ptrCast(@alignCast(ctx.?));
        self.paste(host, kind, text);
    }
    fn eventVtable(_: ?*anyopaque, _: *tui.session.DialogHost, _: *const sandbox.backend.Event) void {}
    fn drawVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, win: vaxis.Window, kind: tui.focus.DialogKind) bool {
        const self: *SessionSkillsDialog = @ptrCast(@alignCast(ctx.?));
        return self.draw(host, win, kind);
    }
    fn layerVtable(ctx: ?*anyopaque, kind: tui.focus.DialogKind) tui.focus.DialogLayer {
        const self: *SessionSkillsDialog = @ptrCast(@alignCast(ctx.?));
        return self.layer(kind);
    }
    fn escapeVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        const self: *SessionSkillsDialog = @ptrCast(@alignCast(ctx.?));
        self.escapeSublayer(host, kind);
    }
    fn tickVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost) void {
        const self: *SessionSkillsDialog = @ptrCast(@alignCast(ctx.?));
        self.tick(host);
    }
    fn shutdownVtable(ctx: ?*anyopaque) void {
        const self: *SessionSkillsDialog = @ptrCast(@alignCast(ctx.?));
        self.shutdown();
    }
};

// ============================================================================
// Tests
// ============================================================================

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectError = std.testing.expectError;
const expectEqualStrings = std.testing.expectEqualStrings;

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

fn findTextStyle(
    screen: *vaxis.Screen,
    needle: []const u8,
    fg: tui.tokens.Rgb,
) bool {
    const needle_len = needle.len;
    if (needle_len == 0) return false;
    for (0..screen.height) |row| {
        var col: u16 = 0;
        while (col < screen.width) : (col += 1) {
            if (col + needle_len > screen.width) break;
            var matched = true;
            for (needle, 0..) |ch, i| {
                const cell = screen.readCell(col + @as(u16, @intCast(i)), @intCast(row)).?;
                if (cell.char.grapheme.len != 1 or cell.char.grapheme[0] != ch) {
                    matched = false;
                    break;
                }
                if (!std.meta.eql(cell.style.fg, fg.toVaxis())) matched = false;
            }
            if (matched) return true;
        }
    }
    return false;
}

const TestBackend = struct {
    allocator: std.mem.Allocator,
    skills_json: []const u8 = "{\"store\":\"/tmp/store\",\"skills\":[\"pdf\",\"frontend-design\"]}",
    next_json: ?[]const u8 = null,
    import_output: []const u8 = "would import pdf\n",
    fail: bool = false,
    fail_json: bool = false,
    error_stderr: []const u8 = "",
    list_calls: usize = 0,
    add_calls: usize = 0,
    import_calls: usize = 0,
    update_calls: usize = 0,
    rm_calls: usize = 0,
    last_repo_buf: [256]u8 = @splat(0),
    last_repo_len: usize = 0,
    last_filters_buf: [8][128]u8 = @splat(@splat(0)),
    last_filters_len: [8]usize = @splat(0),
    last_filters_count: usize = 0,
    last_force: bool = false,
    last_dry_run: bool = false,
    last_skill_buf: [128]u8 = @splat(0),
    last_skill_len: usize = 0,
    last_update_all: bool = false,

    fn init(allocator: std.mem.Allocator) TestBackend {
        return .{ .allocator = allocator };
    }

    fn asBackend(self: *TestBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn lastRepo(self: *const TestBackend) []const u8 {
        return self.last_repo_buf[0..self.last_repo_len];
    }

    fn lastSkill(self: *const TestBackend) []const u8 {
        return self.last_skill_buf[0..self.last_skill_len];
    }

    fn lastFilter(self: *const TestBackend, index: usize) ?[]const u8 {
        if (index >= self.last_filters_count or index >= self.last_filters_buf.len) return null;
        return self.last_filters_buf[index][0..self.last_filters_len[index]];
    }

    fn copy(dest: []u8, len: *usize, value: []const u8) void {
        const n = @min(dest.len, value.len);
        @memcpy(dest[0..n], value[0..n]);
        len.* = n;
    }

    fn makeError(self: *TestBackend) sandbox.backend.BackendError {
        const stderr: ?[]u8 = if (self.error_stderr.len > 0)
            self.allocator.dupe(u8, self.error_stderr) catch null
        else
            null;
        return .{ .kind = .non_zero_exit, .exit_code = 1, .stderr = stderr };
    }

    fn listSkills(ctx: *anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome(sandbox.backend.SkillsList) {
        const self: *TestBackend = @ptrCast(@alignCast(ctx));
        self.list_calls += 1;
        if (self.fail) return .{ .err = self.makeError() };
        if (self.fail_json) return .{ .err = .{ .kind = .malformed_json } };
        const list = sandbox.json_parsers.parseSkillsLs(allocator, self.skills_json) catch return .{ .err = .{ .kind = .malformed_json } };
        return .{ .ok = list };
    }

    fn addSkills(ctx: *anyopaque, _: std.mem.Allocator, options: sandbox.backend.SkillsAddOptions) sandbox.backend.Outcome(void) {
        const self: *TestBackend = @ptrCast(@alignCast(ctx));
        self.add_calls += 1;
        copy(&self.last_repo_buf, &self.last_repo_len, options.repository);
        self.last_force = options.force;
        self.last_filters_count = @min(options.skills.len, self.last_filters_buf.len);
        for (0..self.last_filters_count) |i| {
            self.last_filters_len[i] = 0;
            copy(&self.last_filters_buf[i], &self.last_filters_len[i], options.skills[i]);
        }
        if (self.fail) return .{ .err = self.makeError() };
        if (self.next_json) |json| self.skills_json = json;
        return .{ .ok = {} };
    }

    fn importSkills(ctx: *anyopaque, allocator: std.mem.Allocator, options: sandbox.backend.SkillsImportOptions) sandbox.backend.Outcome([]u8) {
        const self: *TestBackend = @ptrCast(@alignCast(ctx));
        self.import_calls += 1;
        self.last_dry_run = options.dry_run;
        self.last_force = options.force;
        if (self.fail) return .{ .err = self.makeError() };
        if (!options.dry_run) {
            if (self.next_json) |json| self.skills_json = json;
        }
        const bytes = allocator.dupe(u8, self.import_output) catch return .{ .err = .{ .kind = .io_failed } };
        return .{ .ok = bytes };
    }

    fn updateSkills(ctx: *anyopaque, _: std.mem.Allocator, skill: ?[]const u8) sandbox.backend.Outcome(void) {
        const self: *TestBackend = @ptrCast(@alignCast(ctx));
        self.update_calls += 1;
        self.last_update_all = skill == null;
        self.last_skill_len = 0;
        if (skill) |value| copy(&self.last_skill_buf, &self.last_skill_len, value);
        if (self.fail) return .{ .err = self.makeError() };
        if (self.next_json) |json| self.skills_json = json;
        return .{ .ok = {} };
    }

    fn removeSkill(ctx: *anyopaque, _: std.mem.Allocator, skill: []const u8) sandbox.backend.Outcome(void) {
        const self: *TestBackend = @ptrCast(@alignCast(ctx));
        self.rm_calls += 1;
        copy(&self.last_skill_buf, &self.last_skill_len, skill);
        if (self.fail) return .{ .err = self.makeError() };
        if (self.next_json) |json| self.skills_json = json;
        return .{ .ok = {} };
    }

    fn listSandboxes(_: *anyopaque, _: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.SandboxInfo) {
        return .{ .ok = &.{} };
    }
    fn loadNetworkLog(_: *anyopaque, _: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.NetworkLogEntry) {
        return .{ .ok = &.{} };
    }
    fn listPolicies(_: *anyopaque, _: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.PolicyRule) {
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
    fn setSecret(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: sandbox.backend.SetSecretOptions, secret: ?*security.secret_buf.DefaultSecretBuffer) sandbox.backend.Outcome(void) {
        if (secret) |buffer| buffer.wipe();
        return .{ .ok = {} };
    }
    fn removeSecret(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn allowNetwork(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn denyNetwork(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn removeNetworkRule(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: sandbox.backend.RemoveRuleSelector) sandbox.backend.Outcome(void) {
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
        .listSkills = listSkills,
        .addSkills = addSkills,
        .importSkills = importSkills,
        .updateSkills = updateSkills,
        .removeSkill = removeSkill,
    };
};

fn typeText(dialog: *SkillsDialog, backend: sandbox.backend.SbxBackend, text: []const u8) !void {
    for (text) |ch| {
        try dialog.handleKey(.{ .char = ch }, .host_user_key, backend);
    }
}

test "SKL-MGT-001.S1 I2 I3 renders sorted store and mode with active theme tokens and PageUp/PageDown" {
    // @test(SKL-MGT-001.S1#162c803a)
    // @test(SKL-MGT-001.I2#46c6cc3f)
    // @test(SKL-MGT-001.I3#e0fd2f3c)
    // @test(SKL-MGT-001.I7#25809b26)
    const allocator = std.testing.allocator;
    const previous_theme = tui.tokens.activeTheme();
    defer tui.tokens.setActiveTheme(previous_theme);
    tui.tokens.setActiveTheme(tui.tokens.light_theme);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "store/pdf");
    try tmp.dir.createDirPath(std.testing.io, "store/frontend-design");
    const store = try testAbsPath(&tmp, allocator, "store");
    defer allocator.free(store);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nsandboxOptions:\n  skills: readonly\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "store/frontend-design/SKILL.md",
        .data = "name: frontend-design\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "store/pdf/SKILL.md",
        .data = "name: pdf\ndescription: Work with PDF documents\n",
    });
    const skills_json = try std.fmt.allocPrint(allocator, "{{\"store\":\"{s}\",\"skills\":[\"pdf\",\"frontend-design\"]}}", .{store});
    defer allocator.free(skills_json);
    var backend = TestBackend.init(allocator);
    backend.skills_json = skills_json;

    var dialog = try SkillsDialog.init(allocator, std.testing.io, .{
        .local_path = local_path,
        .sandbox_active = true,
    });
    defer dialog.deinit();
    try dialog.loadFromBackend(backend.asBackend());
    try expectEqual(@as(usize, 2), dialog.count());
    try expectEqualStrings("frontend-design", dialog.skillAt(0).?);
    try expectEqualStrings("pdf", dialog.skillAt(1).?);
    try expectEqual(manager.SkillsMode.readonly, dialog.mode());

    var renderer = SkillsDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 160, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const text = try screenText(allocator, &screen);
    defer allocator.free(text);
    try expect(std.mem.indexOf(u8, text, "Mode: [readonly] (sbxenv.yaml)") != null);
    try expect(std.mem.indexOf(u8, text, store) != null);
    const front_idx = std.mem.indexOf(u8, text, "frontend-design").?;
    const pdf_idx = std.mem.indexOf(u8, text, "pdf").?;
    try expect(front_idx < pdf_idx);
    try expect(std.mem.indexOf(u8, text, "name: frontend-design") != null);
    try expect(std.mem.indexOf(u8, text, "next start") != null);
    // Active theme tokens drive border, surface and selected-row styling.
    try expectEqual(tui.tokens.light_theme.border_dialog.toVaxis(), screen.readCell(0, 0).?.style.fg);
    try expectEqual(tui.tokens.light_theme.surface_panel.toVaxis(), screen.readCell(2, 1).?.style.bg);
    const selected_row: u16 = 5;
    try expectEqual(tui.tokens.light_theme.surface_selection.toVaxis(), screen.readCell(2, selected_row).?.style.bg);

    // PageDown/PageUp fast scroll using visible_rows populated by the renderer.
    var many_backend = TestBackend.init(allocator);
    many_backend.skills_json =
        "{\"store\":\"/tmp/store\",\"skills\":[\"skill-01\",\"skill-02\",\"skill-03\",\"skill-04\",\"skill-05\",\"skill-06\",\"skill-07\",\"skill-08\",\"skill-09\",\"skill-10\",\"skill-11\",\"skill-12\"]}";
    var many = try SkillsDialog.init(allocator, std.testing.io, .{ .local_path = "/nonexistent-sbxenv.yaml" });
    defer many.deinit();
    try many.loadFromBackend(many_backend.asBackend());
    var small = try vaxis.Screen.init(allocator, .{ .rows = 14, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer small.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&small), &many);
    const page = many.pageSize();
    try expect(page >= 2);
    try many.handleKey(.page_down, .host_user_key, many_backend.asBackend());
    try expectEqual(page, many.selectedIndex());
    try many.handleKey(.page_down, .host_user_key, many_backend.asBackend());
    try expectEqual(page * 2, many.selectedIndex());
    try many.handleKey(.page_up, .host_user_key, many_backend.asBackend());
    try expectEqual(page, many.selectedIndex());
    try expectEqual(Key.page_down, mapKey(.{ .codepoint = vaxis.Key.page_down }).?);
    try expectEqual(Key.page_up, mapKey(.{ .codepoint = vaxis.Key.page_up }).?);
}

test "SKL-MGT-001.S2 I3 I4 I8 add form validates, submits, refreshes and shows next-start notice" {
    // @test(SKL-MGT-001.S2#d003e8f0)
    // @test(SKL-MGT-001.I3#e0fd2f3c)
    // @test(SKL-MGT-001.I4#bd933b10)
    // @test(SKL-MGT-001.I8#4eb66364)
    const allocator = std.testing.allocator;
    const previous_theme = tui.tokens.activeTheme();
    defer tui.tokens.setActiveTheme(previous_theme);
    tui.tokens.setActiveTheme(tui.tokens.dark_theme);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\n" });
    var backend = TestBackend.init(allocator);
    backend.skills_json = "{\"store\":\"/tmp/store\",\"skills\":[\"frontend-design\"]}";
    backend.next_json = "{\"store\":\"/tmp/store\",\"skills\":[\"frontend-design\",\"pdf\",\"webapp\"]}";
    backend.import_output = "would import pdf\n";

    var dialog = try SkillsDialog.init(allocator, std.testing.io, .{
        .local_path = local_path,
        .sandbox_active = true,
    });
    defer dialog.deinit();
    try dialog.loadFromBackend(backend.asBackend());

    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try expectEqual(Layer.add_form, dialog.layer);
    // Invalid repository rejected inline with zero backend calls.
    try typeText(&dialog, backend.asBackend(), "-bad/repo");
    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
    try expectEqual(Layer.add_form, dialog.layer);
    try expectEqual(@as(usize, 0), backend.add_calls);
    try expect(dialog.inlineError() != null);
    for (0..dialog.form.repo_len) |_| try dialog.handleKey(.backspace, .host_user_key, backend.asBackend());

    try dialog.handlePaste("anthropics/skills", .host_user_key);
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try expectEqual(AddField.skills_filter, dialog.form.field);
    try dialog.handlePaste("pdf", .host_user_key);
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try expectEqual(AddField.overwrite, dialog.form.field);
    try dialog.handleKey(.up, .host_user_key, backend.asBackend());
    try expectEqual(AddField.skills_filter, dialog.form.field);
    try dialog.handleKey(.up, .host_user_key, backend.asBackend());
    try expectEqual(AddField.repository, dialog.form.field);
    try dialog.handleKey(.down, .host_user_key, backend.asBackend());
    try expectEqual(AddField.skills_filter, dialog.form.field);
    try dialog.handleKey(.down, .host_user_key, backend.asBackend());
    try expectEqual(AddField.overwrite, dialog.form.field);
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, backend.asBackend());
    try expect(dialog.form.overwrite);
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, backend.asBackend());
    try expect(!dialog.form.overwrite);
    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());

    try expectEqual(Layer.root, dialog.layer);
    try expectEqual(@as(usize, 1), backend.add_calls);
    try expectEqualStrings("anthropics/skills", backend.lastRepo());
    try expectEqualStrings("pdf", backend.lastFilter(0).?);
    try expect(!backend.last_force);
    try expectEqual(@as(usize, 3), dialog.count());
    try expectEqualStrings("frontend-design", dialog.skillAt(0).?);
    try expectEqualStrings("pdf", dialog.skillAt(1).?);
    try expectEqualStrings("webapp", dialog.skillAt(2).?);
    try expect(dialog.success() != null);
    try expect(std.mem.indexOf(u8, dialog.success().?, "next start") != null);

    var renderer = SkillsDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const text = try screenText(allocator, &screen);
    defer allocator.free(text);
    try expect(std.mem.indexOf(u8, text, "Installed skills from anthropics/skills") != null);
    try expect(std.mem.indexOf(u8, text, "next start") != null);
    try expect(findTextStyle(&screen, "Installed skills", tui.tokens.dark_theme.success));

    // Force checkbox passes --force through add options.
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try dialog.handlePaste("owner/repo", .host_user_key);
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, backend.asBackend());
    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
    try expectEqual(@as(usize, 2), backend.add_calls);
    try expect(backend.last_force);

    // Import dry-run preview + explicit confirmation with force.
    try dialog.handleKey(.{ .char = 'i' }, .host_user_key, backend.asBackend());
    try expectEqual(Layer.confirm_import, dialog.layer);
    try expectEqual(@as(usize, 1), backend.import_calls);
    try expect(backend.last_dry_run);
    var confirm_screen = try vaxis.Screen.init(allocator, .{ .rows = 22, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer confirm_screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&confirm_screen), &dialog);
    const confirm_text = try screenText(allocator, &confirm_screen);
    defer allocator.free(confirm_text);
    try expect(std.mem.indexOf(u8, confirm_text, "would import pdf") != null);
    try expect(std.mem.indexOf(u8, confirm_text, "Import with --force") != null);
    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, backend.asBackend());
    try expectEqual(Layer.root, dialog.layer);
    try expectEqual(@as(usize, 2), backend.import_calls);
    try expect(!backend.last_dry_run);
    try expect(backend.last_force);
    try expect(std.mem.indexOf(u8, dialog.success().?, "Imported local agent skills") != null);
    try expect(std.mem.indexOf(u8, dialog.success().?, "next start") != null);

    // Update selected and all repository skills.
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, backend.asBackend());
    try dialog.handleKey(.{ .char = 'u' }, .host_user_key, backend.asBackend());
    try expectEqual(@as(usize, 1), backend.update_calls);
    try expectEqualStrings("pdf", backend.lastSkill());
    try expect(!backend.last_update_all);
    try expect(std.mem.indexOf(u8, dialog.success().?, "Updated skill 'pdf'") != null);
    try dialog.handleKey(.{ .char = 'U' }, .host_user_key, backend.asBackend());
    try expectEqual(@as(usize, 2), backend.update_calls);
    try expect(backend.last_update_all);

    // Refresh r reloads from backend.
    const before_lists = backend.list_calls;
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, backend.asBackend());
    try expectEqual(before_lists + 1, backend.list_calls);
}

test "SKL-MGT-001.S3 I4 delete confirms, removes immediately and renders danger border" {
    // @test(SKL-MGT-001.S3#da4e58ce)
    // @test(SKL-MGT-001.I4#bd933b10)
    // @test(SKL-MGT-001.I7#25809b26)
    const allocator = std.testing.allocator;
    const previous_theme = tui.tokens.activeTheme();
    defer tui.tokens.setActiveTheme(previous_theme);
    tui.tokens.setActiveTheme(tui.tokens.light_theme);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var backend = TestBackend.init(allocator);
    backend.skills_json = "{\"store\":\"/tmp/store\",\"skills\":[\"frontend-design\",\"pdf\"]}";
    backend.next_json = "{\"store\":\"/tmp/store\",\"skills\":[\"frontend-design\"]}";
    var dialog = try SkillsDialog.init(allocator, std.testing.io, .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.loadFromBackend(backend.asBackend());

    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, backend.asBackend());
    try expectEqualStrings("pdf", dialog.selectedSkill().?);
    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, backend.asBackend());
    try expectEqual(Layer.confirm_delete, dialog.layer);
    try expectEqual(@as(usize, 0), backend.rm_calls);

    var renderer = SkillsDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const confirm_text = try screenText(allocator, &screen);
    defer allocator.free(confirm_text);
    try expect(std.mem.indexOf(u8, confirm_text, "Remove skill 'pdf'?") != null);
    try expect(std.mem.indexOf(u8, confirm_text, "immediately") != null);
    try expectEqual(tui.tokens.light_theme.border_danger.toVaxis(), screen.readCell(0, 0).?.style.fg);

    try dialog.handleKey(.{ .char = 'n' }, .host_user_key, backend.asBackend());
    try expectEqual(Layer.root, dialog.layer);
    try expectEqual(@as(usize, 0), backend.rm_calls);

    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, backend.asBackend());
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, backend.asBackend());
    try expectEqual(Layer.root, dialog.layer);
    try expectEqual(@as(usize, 1), backend.rm_calls);
    try expectEqualStrings("pdf", backend.lastSkill());
    try expectEqual(@as(usize, 1), dialog.count());
    try expectEqualStrings("frontend-design", dialog.skillAt(0).?);
    try expect(std.mem.indexOf(u8, dialog.success().?, "Removed skill 'pdf'") != null);
    try expect(std.mem.indexOf(u8, dialog.success().?, "immediate") != null);
}

test "SKL-MGT-001.E1 E2 I7 validation, backend errors, sanitization and host-user authz" {
    // @test(SKL-MGT-001.E1#6a00120b)
    // @test(SKL-MGT-001.E2#63d8ea67)
    // @test(SKL-MGT-001.I7#25809b26)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var backend = TestBackend.init(allocator);
    backend.skills_json = "{\"store\":\"/tmp/store\\u001b]2;hijack\\u0007\",\"skills\":[\"pdf\",\"frontend\\u001b[31m-design\"]}";
    var dialog = try SkillsDialog.init(allocator, std.testing.io, .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.loadFromBackend(backend.asBackend());

    // Non-host origins are rejected before any mutation or state change.
    const origins = [_]security.authz.Origin{ .daemon_event, .agent_pty_output, .automatic_timer };
    for (origins) |origin| {
        try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.{ .char = 'a' }, origin, backend.asBackend()));
        try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.{ .char = 'd' }, origin, backend.asBackend()));
        try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.{ .char = 'i' }, origin, backend.asBackend()));
        try expectError(error.ExplicitHostUserActionRequired, dialog.handlePaste("owner/repo", origin));
    }
    try expectEqual(Layer.root, dialog.layer);
    try expectEqual(@as(usize, 0), backend.add_calls + backend.import_calls + backend.rm_calls);

    var renderer = SkillsDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const sanitized = try screenText(allocator, &screen);
    defer allocator.free(sanitized);
    try expect(std.mem.indexOf(u8, sanitized, "hijack") == null);
    try expect(std.mem.indexOf(u8, sanitized, "RED") == null);
    try expect(std.mem.indexOfScalar(u8, sanitized, 0x1b) == null);
    try expect(std.mem.indexOfScalar(u8, sanitized, 0x07) == null);

    // Invalid add inputs stay inline with zero backend calls.
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try dialog.handlePaste("owner/repo", .host_user_key);
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try dialog.handlePaste("pdf,,bad", .host_user_key);
    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
    try expectEqual(Layer.add_form, dialog.layer);
    try expectEqual(@as(usize, 0), backend.add_calls);
    try expect(dialog.inlineError() != null);
    // Clear filter and enter invalid hyphen skill.
    while (dialog.form.filter_len > 0) try dialog.handleKey(.backspace, .host_user_key, backend.asBackend());
    try dialog.handlePaste("-force", .host_user_key);
    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
    try expectEqual(@as(usize, 0), backend.add_calls);
    try dialog.handleKey(.escape, .host_user_key, backend.asBackend());
    try expectEqual(Layer.root, dialog.layer);

    // Backend failures preserve last valid list and show sanitized inline errors.
    backend.fail = true;
    backend.error_stderr = "\x1b]2;hijack\x07 daemon exploded\x00";
    try expectError(error.BackendFailed, dialog.refreshFromBackend(backend.asBackend()));
    try expectEqual(@as(usize, 2), dialog.count());
    try expect(std.mem.indexOf(u8, dialog.skillAt(0).?, "frontend") != null);
    try expectEqualStrings("pdf", dialog.skillAt(1).?);
    try expect(dialog.inlineError() != null);
    try expect(std.mem.indexOf(u8, dialog.inlineError().?, "daemon exploded") != null);
    try expect(std.mem.indexOf(u8, dialog.inlineError().?, "hijack") == null);
    try expect(std.mem.indexOfScalar(u8, dialog.inlineError().?, 0x1b) == null);
    try expect(std.mem.indexOfScalar(u8, dialog.inlineError().?, 0x07) == null);

    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, backend.asBackend());
    try expectEqual(@as(usize, 2), dialog.count());
    try dialog.handleKey(.{ .char = 'i' }, .host_user_key, backend.asBackend());
    try expectEqual(Layer.root, dialog.layer);
    try expectEqual(@as(usize, 2), dialog.count());
    try dialog.handleKey(.{ .char = 'u' }, .host_user_key, backend.asBackend());
    try expectEqual(@as(usize, 2), dialog.count());
    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, backend.asBackend());
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, backend.asBackend());
    try expectEqual(Layer.root, dialog.layer);
    try expectEqual(@as(usize, 2), dialog.count());

    // Malformed JSON refresh preserves last valid list.
    backend.fail = false;
    backend.fail_json = true;
    try expectError(error.BackendFailed, dialog.refreshFromBackend(backend.asBackend()));
    try expectEqual(@as(usize, 2), dialog.count());
}

test "SkillsDialog draw preserves status precedence and is OOM safe" {
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            const previous_theme = tui.tokens.activeTheme();
            defer tui.tokens.setActiveTheme(previous_theme);
            tui.tokens.setActiveTheme(tui.tokens.dark_theme);
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            try tmp.dir.createDirPath(std.testing.io, "store/pdf");
            const store = try testAbsPath(&tmp, allocator, "store");
            defer allocator.free(store);
            const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
            defer allocator.free(local_path);
            try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "store/pdf/SKILL.md", .data = "name: pdf\n" });
            const skills_json = try std.fmt.allocPrint(allocator, "{{\"store\":\"{s}\",\"skills\":[\"pdf\"]}}", .{store});
            defer allocator.free(skills_json);
            var backend = TestBackend.init(allocator);
            backend.skills_json = skills_json;
            var dialog = try SkillsDialog.init(allocator, std.testing.io, .{ .local_path = local_path });
            defer dialog.deinit();
            try dialog.loadFromBackend(backend.asBackend());
            dialog.error_text = try allocator.dupe(u8, "error wins");
            dialog.notice_text = try allocator.dupe(u8, "notice second");
            dialog.success_text = try allocator.dupe(u8, "success third");
            var renderer = SkillsDialogRenderer.init(allocator);
            defer renderer.deinit();
            var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
            defer screen.deinit(allocator);
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
            try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
            try dialog.handleKey(.escape, .host_user_key, backend.asBackend());
            try dialog.handleKey(.{ .char = 'i' }, .host_user_key, backend.asBackend());
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
            try dialog.handleKey(.escape, .host_user_key, backend.asBackend());
            try dialog.handleKey(.{ .char = 'd' }, .host_user_key, backend.asBackend());
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});

    const allocator = std.testing.allocator;
    const previous_theme = tui.tokens.activeTheme();
    defer tui.tokens.setActiveTheme(previous_theme);
    tui.tokens.setActiveTheme(tui.tokens.dark_theme);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var backend = TestBackend.init(allocator);
    var dialog = try SkillsDialog.init(allocator, std.testing.io, .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.loadFromBackend(backend.asBackend());
    try dialog.setError("inline error wins");
    // Force notice+success coexist to check inlineError -> notice -> success precedence.
    dialog.notice_text = try allocator.dupe(u8, "notice second");
    dialog.success_text = try allocator.dupe(u8, "success third");
    var renderer = SkillsDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try expect(findTextStyle(&screen, "inline error wins", tui.tokens.dark_theme.danger));
    try expect(!findTextStyle(&screen, "notice second", tui.tokens.dark_theme.warning));
    // Notice wins over success when no inline error.
    allocator.free(dialog.error_text.?);
    dialog.error_text = null;
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try expect(findTextStyle(&screen, "notice second", tui.tokens.dark_theme.warning));
    try expect(!findTextStyle(&screen, "success third", tui.tokens.dark_theme.success));
    // Success is shown when no error/notice is active.
    allocator.free(dialog.notice_text.?);
    dialog.notice_text = null;
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try expect(findTextStyle(&screen, "success third", tui.tokens.dark_theme.success));
}

test "SKL-MGT-001 mapKey resolves shifted and paging vaxis keys" {
    // @test(SKL-MGT-001.I3#e0fd2f3c)
    try expectEqual(Key.up, mapKey(.{ .codepoint = vaxis.Key.up }).?);
    try expectEqual(Key.down, mapKey(.{ .codepoint = vaxis.Key.down }).?);
    try expectEqual(Key.page_up, mapKey(.{ .codepoint = vaxis.Key.page_up }).?);
    try expectEqual(Key.page_down, mapKey(.{ .codepoint = vaxis.Key.page_down }).?);
    try expectEqual(Key.tab, mapKey(.{ .codepoint = vaxis.Key.tab }).?);
    try expectEqual(Key.enter, mapKey(.{ .codepoint = vaxis.Key.enter }).?);
    try expectEqual(Key.escape, mapKey(.{ .codepoint = vaxis.Key.escape }).?);
    try expectEqual(Key{ .char = 'a' }, mapKey(.{ .codepoint = 0, .text = "a" }).?);
    try expectEqual(Key{ .char = 'A' }, mapKey(.{ .codepoint = 'a', .shifted_codepoint = 'A', .mods = .{ .shift = true } }).?);
    try expectEqual(Key{ .char = 'U' }, mapKey(.{ .codepoint = 'u', .mods = .{ .shift = true } }).?);
}

// ---------------------------------------------------------------------------
// Session async loader tests
// ---------------------------------------------------------------------------

const TestPort = struct {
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

const DummyOscWriter = struct {
    fn write(_: ?*anyopaque, _: []const u8) tui.osc2.WriteError!void {}
};

const GatedSkillsBackend = struct {
    skills_json: []const u8,
    next_json: []const u8 = "{\"store\":\"/tmp/store\",\"skills\":[\"frontend-design\",\"pdf\"]}",
    import_output: []const u8 = "would import pdf\n",
    gate_list: std.atomic.Value(bool) = .init(false),
    gate_add: std.atomic.Value(bool) = .init(false),
    gate_import: std.atomic.Value(bool) = .init(false),
    gate_update: std.atomic.Value(bool) = .init(false),
    gate_rm: std.atomic.Value(bool) = .init(false),
    list_entered: std.atomic.Value(usize) = .init(0),
    add_entered: std.atomic.Value(usize) = .init(0),
    import_entered: std.atomic.Value(usize) = .init(0),
    update_entered: std.atomic.Value(usize) = .init(0),
    rm_entered: std.atomic.Value(usize) = .init(0),
    add_calls: std.atomic.Value(usize) = .init(0),
    import_calls: std.atomic.Value(usize) = .init(0),
    update_calls: std.atomic.Value(usize) = .init(0),
    rm_calls: std.atomic.Value(usize) = .init(0),

    fn from(ctx: ?*anyopaque) *GatedSkillsBackend {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn asBackend(self: *GatedSkillsBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn waitFlag(flag: *std.atomic.Value(bool)) void {
        while (!flag.load(.acquire)) {
            std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }

    fn listSkills(ctx: *anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome(sandbox.backend.SkillsList) {
        const self = from(ctx);
        _ = self.list_entered.fetchAdd(1, .acq_rel);
        waitFlag(&self.gate_list);
        const list = sandbox.json_parsers.parseSkillsLs(allocator, self.skills_json) catch return .{ .err = .{ .kind = .malformed_json } };
        return .{ .ok = list };
    }

    fn addSkills(ctx: *anyopaque, _: std.mem.Allocator, _: sandbox.backend.SkillsAddOptions) sandbox.backend.Outcome(void) {
        const self = from(ctx);
        _ = self.add_entered.fetchAdd(1, .acq_rel);
        waitFlag(&self.gate_add);
        _ = self.add_calls.fetchAdd(1, .acq_rel);
        self.skills_json = self.next_json;
        return .{ .ok = {} };
    }

    fn importSkills(ctx: *anyopaque, allocator: std.mem.Allocator, options: sandbox.backend.SkillsImportOptions) sandbox.backend.Outcome([]u8) {
        const self = from(ctx);
        _ = self.import_entered.fetchAdd(1, .acq_rel);
        waitFlag(&self.gate_import);
        _ = self.import_calls.fetchAdd(1, .acq_rel);
        if (!options.dry_run) self.skills_json = self.next_json;
        const bytes = allocator.dupe(u8, self.import_output) catch return .{ .err = .{ .kind = .io_failed } };
        return .{ .ok = bytes };
    }

    fn updateSkills(ctx: *anyopaque, _: std.mem.Allocator, _: ?[]const u8) sandbox.backend.Outcome(void) {
        const self = from(ctx);
        _ = self.update_entered.fetchAdd(1, .acq_rel);
        waitFlag(&self.gate_update);
        _ = self.update_calls.fetchAdd(1, .acq_rel);
        self.skills_json = self.next_json;
        return .{ .ok = {} };
    }

    fn removeSkill(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome(void) {
        const self = from(ctx);
        _ = self.rm_entered.fetchAdd(1, .acq_rel);
        waitFlag(&self.gate_rm);
        _ = self.rm_calls.fetchAdd(1, .acq_rel);
        self.skills_json = self.next_json;
        return .{ .ok = {} };
    }

    fn listSandboxes(_: *anyopaque, _: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.SandboxInfo) {
        return .{ .ok = &.{} };
    }
    fn loadNetworkLog(_: *anyopaque, _: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.NetworkLogEntry) {
        return .{ .ok = &.{} };
    }
    fn listPolicies(_: *anyopaque, _: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.PolicyRule) {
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
    fn setSecret(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: sandbox.backend.SetSecretOptions, secret: ?*security.secret_buf.DefaultSecretBuffer) sandbox.backend.Outcome(void) {
        if (secret) |buffer| buffer.wipe();
        return .{ .ok = {} };
    }
    fn removeSecret(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn allowNetwork(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn denyNetwork(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn removeNetworkRule(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: sandbox.backend.RemoveRuleSelector) sandbox.backend.Outcome(void) {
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
        .listSkills = listSkills,
        .addSkills = addSkills,
        .importSkills = importSkills,
        .updateSkills = updateSkills,
        .removeSkill = removeSkill,
    };
};

fn waitSkillsAtomic(counter: *std.atomic.Value(usize), expected: usize) !void {
    for (0..500) |_| {
        if (counter.load(.acquire) >= expected) return;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    return error.TestTimeout;
}

fn tickSkillsUntilIdle(provider: tui.session.DialogProvider, host: *tui.session.DialogHost, controller: *SessionSkillsDialog) !void {
    const tick_fn = provider.vtable.tick.?;
    for (0..500) |_| {
        tick_fn(provider.ctx, host);
        if (controller.job == null) return;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    return error.TestTimeout;
}

test "SKL-MGT-001.I6 I8 SessionSkillsDialog runs async loader for load, add, import, update and remove" {
    // @test(SKL-MGT-001.I6#b3851556)
    // @test(SKL-MGT-001.I8#4eb66364)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nname: claude-demo\nagent: claude\nworkspace: /tmp\nsandboxOptions:\n  skills: readonly\n",
    });

    var gated = GatedSkillsBackend{
        .skills_json = "{\"store\":\"/tmp/store\",\"skills\":[\"frontend-design\"]}",
        .next_json = "{\"store\":\"/tmp/store\",\"skills\":[\"frontend-design\",\"pdf\",\"webapp\"]}",
        .import_output = "would import \x1b[31mpdf\x1b[0m\n",
    };
    var router = try tui.router.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &TestPort.vtable },
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var bar = tui.status_bar.StatusBarState{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-demo",
        .writer = .{ .ctx = null, .writeFn = DummyOscWriter.write },
    });
    defer osc.deinit();
    var dummy_worker: sandbox.events.EventWorker = undefined;
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = gated.asBackend(),
        .worker = &dummy_worker,
        .sandbox_name = "claude-demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
        .local_sbxenv_path = local_path,
        .async_jobs = true,
        .now_ms = 0,
    };
    var controller = SessionSkillsDialog.init(.{ .io = std.testing.io, .local_path = local_path });
    defer controller.deinit();
    const provider = controller.provider();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);

    // 1. Opening starts async load and renders live loader.
    provider.vtable.open.?(provider.ctx, &host, .secrets);
    try waitSkillsAtomic(&gated.list_entered, 1);
    try expect(provider.vtable.draw.?(provider.ctx, &host, rootWindow(&screen), .secrets));
    {
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try expect(std.mem.indexOf(u8, text, "Loading shared skills...") != null);
    }
    gated.gate_list.store(true, .release);
    try tickSkillsUntilIdle(provider, &host, &controller);
    try expectEqual(@as(usize, 1), controller.dialog.?.count());

    // 2. Add runs async, wipes form on completion, updates list, shows next-start success.
    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = 'a' });
    provider.vtable.paste.?(provider.ctx, &host, .secrets, "anthropics/skills");
    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = vaxis.Key.tab });
    provider.vtable.paste.?(provider.ctx, &host, .secrets, "pdf");
    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = vaxis.Key.enter });
    try waitSkillsAtomic(&gated.add_entered, 1);
    host.now_ms = tui.loader.frame_interval_ms * 2;
    try expect(provider.vtable.draw.?(provider.ctx, &host, rootWindow(&screen), .secrets));
    {
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try expect(std.mem.indexOf(u8, text, tui.loader.spinner_frames[2]) != null);
        try expect(std.mem.indexOf(u8, text, "Adding skills from 'anthropics/skills'...") != null);
    }
    gated.gate_add.store(true, .release);
    try tickSkillsUntilIdle(provider, &host, &controller);
    try expectEqual(@as(usize, 1), gated.add_calls.load(.acquire));
    try expectEqual(Layer.root, controller.dialog.?.layer);
    try expectEqual(@as(usize, 3), controller.dialog.?.count());
    try expect(std.mem.indexOf(u8, controller.dialog.?.success().?, "next start") != null);

    // 3. Import preview async, then force import async with loader.
    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = 'i' });
    try waitSkillsAtomic(&gated.import_entered, 1);
    try expect(provider.vtable.draw.?(provider.ctx, &host, rootWindow(&screen), .secrets));
    {
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try expect(std.mem.indexOf(u8, text, "Checking local agent skills...") != null);
    }
    gated.gate_import.store(true, .release);
    try tickSkillsUntilIdle(provider, &host, &controller);
    try expectEqual(Layer.confirm_import, controller.dialog.?.layer);
    try expect(std.mem.indexOf(u8, controller.dialog.?.pending_import_preview.?, "would import pdf") != null);
    try expect(std.mem.indexOf(u8, controller.dialog.?.pending_import_preview.?, "RED") == null);
    gated.gate_import.store(false, .release);
    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = 'f' });
    try waitSkillsAtomic(&gated.import_entered, 2);
    host.now_ms = tui.loader.frame_interval_ms * 2;
    try expect(provider.vtable.draw.?(provider.ctx, &host, rootWindow(&screen), .secrets));
    {
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try expect(std.mem.indexOf(u8, text, tui.loader.spinner_frames[2]) != null);
        try expect(std.mem.indexOf(u8, text, "Importing local agent skills...") != null);
    }
    gated.gate_import.store(true, .release);
    try tickSkillsUntilIdle(provider, &host, &controller);
    try expectEqual(@as(usize, 2), gated.import_calls.load(.acquire));
    try expectEqual(Layer.root, controller.dialog.?.layer);
    try expect(std.mem.indexOf(u8, controller.dialog.?.success().?, "Imported local agent skills") != null);

    // 4. Update selected and all async with loader.
    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = 'u' });
    try waitSkillsAtomic(&gated.update_entered, 1);
    host.now_ms = tui.loader.frame_interval_ms * 2;
    try expect(provider.vtable.draw.?(provider.ctx, &host, rootWindow(&screen), .secrets));
    {
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try expect(std.mem.indexOf(u8, text, "Updating skill 'frontend-design'...") != null);
    }
    gated.gate_update.store(true, .release);
    try tickSkillsUntilIdle(provider, &host, &controller);
    try expect(std.mem.indexOf(u8, controller.dialog.?.success().?, "Updated skill 'frontend-design'") != null);
    gated.gate_update.store(false, .release);
    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = 'U' });
    try waitSkillsAtomic(&gated.update_entered, 2);
    host.now_ms = tui.loader.frame_interval_ms * 2;
    try expect(provider.vtable.draw.?(provider.ctx, &host, rootWindow(&screen), .secrets));
    {
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try expect(std.mem.indexOf(u8, text, tui.loader.spinner_frames[2]) != null);
        try expect(std.mem.indexOf(u8, text, "Updating repository skills...") != null);
    }
    gated.gate_update.store(true, .release);
    try tickSkillsUntilIdle(provider, &host, &controller);
    try expect(std.mem.indexOf(u8, controller.dialog.?.success().?, "Updated repository skills") != null);

    // 5. Remove confirm -> async rm with loader.
    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = 'd' });
    try expectEqual(Layer.confirm_delete, controller.dialog.?.layer);
    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = 'y' });
    try waitSkillsAtomic(&gated.rm_entered, 1);
    try expect(provider.vtable.draw.?(provider.ctx, &host, rootWindow(&screen), .secrets));
    {
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try expect(std.mem.indexOf(u8, text, "Removing skill 'frontend-design'...") != null);
    }
    gated.gate_rm.store(true, .release);
    try tickSkillsUntilIdle(provider, &host, &controller);
    try expectEqual(@as(usize, 1), gated.rm_calls.load(.acquire));
    try expectEqual(Layer.root, controller.dialog.?.layer);
    try expect(std.mem.indexOf(u8, controller.dialog.?.success().?, "Removed skill 'frontend-design'") != null);

    provider.vtable.shutdown.?(provider.ctx);
}

test "SKL-MGT-001.I7 I8 SessionSkillsDialog sanitizes rendered session state and notices" {
    // @test(SKL-MGT-001.I7#25809b26)
    // @test(SKL-MGT-001.I8#4eb66364)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var backend = TestBackend.init(allocator);
    backend.skills_json = "{\"store\":\"/tmp/store\",\"skills\":[\"pdf\"]}";
    backend.next_json = "{\"store\":\"/tmp/store\",\"skills\":[\"pdf\",\"webapp\"]}";
    var router = try tui.router.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &TestPort.vtable },
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var bar = tui.status_bar.StatusBarState{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-demo",
        .writer = .{ .ctx = null, .writeFn = DummyOscWriter.write },
    });
    defer osc.deinit();
    var dummy_worker: sandbox.events.EventWorker = undefined;
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = backend.asBackend(),
        .worker = &dummy_worker,
        .sandbox_name = "claude-demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
        .local_sbxenv_path = local_path,
        .async_jobs = false,
    };
    var controller = SessionSkillsDialog.init(.{ .io = std.testing.io, .local_path = local_path, .sandbox_active = false });
    defer controller.deinit();
    const provider = controller.provider();
    provider.vtable.open.?(provider.ctx, &host, .secrets);
    try expectEqual(@as(usize, 1), controller.dialog.?.count());
    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = 'a' });
    provider.vtable.paste.?(provider.ctx, &host, .secrets, "anthropics/skills");
    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = vaxis.Key.enter });
    try expectEqual(@as(usize, 2), controller.dialog.?.count());
    // sandbox_active=false still reports import/add success without next-start note text.
    try expect(std.mem.indexOf(u8, controller.dialog.?.success().?, "next start") == null);
    provider.vtable.close.?(provider.ctx, .secrets);
}

test "SKL-MGT-001.I7 sanitizes rendered loading messages and adversarial update targets" {
    // @test(SKL-MGT-001.I7#25809b26)
    const allocator = std.testing.allocator;
    const previous_theme = tui.tokens.activeTheme();
    defer tui.tokens.setActiveTheme(previous_theme);
    tui.tokens.setActiveTheme(tui.tokens.dark_theme);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);

    // Raw unsanitized loading bytes injected past Display.set must be stripped by renderers.
    var empty_backend = TestBackend.init(allocator);
    empty_backend.skills_json = "{\"store\":\"/tmp/store\",\"skills\":[]}";
    var dialog = try SkillsDialog.init(allocator, std.testing.io, .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.loadFromBackend(empty_backend.asBackend());
    const raw_loading = "Loading \x1b]2;LOAD_SENTINEL\x07\x1b[31mred\x1b[0m skills...";
    @memset(&dialog.loading.buf, 0);
    @memcpy(dialog.loading.buf[0..raw_loading.len], raw_loading);
    dialog.loading.len = raw_loading.len;
    dialog.loading.active = true;
    dialog.loading.frame = 0;
    try expect(std.mem.indexOfScalar(u8, dialog.loading.message().?, 0x1b) != null);
    var renderer = SkillsDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const loading_text = try screenText(allocator, &screen);
    defer allocator.free(loading_text);
    try expect(std.mem.indexOf(u8, loading_text, "Loading") != null);
    try expect(std.mem.indexOf(u8, loading_text, "LOAD_SENTINEL") == null);
    try expect(std.mem.indexOfScalar(u8, loading_text, 0x1b) == null);
    try expect(std.mem.indexOfScalar(u8, loading_text, 0x07) == null);

    // Adversarial skill names selected for update are rejected before spawning any worker.
    var bad_backend = TestBackend.init(allocator);
    bad_backend.skills_json = "{\"store\":\"/tmp/store\",\"skills\":[\"frontend\\u001b]2;SKILL_SENTINEL\\u0007-design\",\"pdf\"]}";
    var router = try tui.router.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &TestPort.vtable },
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var bar = tui.status_bar.StatusBarState{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-demo",
        .writer = .{ .ctx = null, .writeFn = DummyOscWriter.write },
    });
    defer osc.deinit();
    var dummy_worker: sandbox.events.EventWorker = undefined;
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = bad_backend.asBackend(),
        .worker = &dummy_worker,
        .sandbox_name = "claude-demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
        .local_sbxenv_path = local_path,
        .async_jobs = true,
    };
    var controller = SessionSkillsDialog.init(.{ .io = std.testing.io, .local_path = local_path });
    defer controller.deinit();
    const provider = controller.provider();
    var async_screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer async_screen.deinit(allocator);
    provider.vtable.open.?(provider.ctx, &host, .secrets);
    try tickSkillsUntilIdle(provider, &host, &controller);
    try expect(std.mem.indexOfScalar(u8, controller.dialog.?.selectedSkill().?, 0x1b) != null);
    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = 'u' });
    try expect(controller.job == null);
    try expectEqual(@as(usize, 0), bad_backend.update_calls);
    try expect(controller.dialog.?.inlineError() != null);
    try expect(provider.vtable.draw.?(provider.ctx, &host, rootWindow(&async_screen), .secrets));
    const async_text = try screenText(allocator, &async_screen);
    defer allocator.free(async_text);
    try expect(std.mem.indexOf(u8, async_text, "SKILL_SENTINEL") == null);
    try expect(std.mem.indexOfScalar(u8, async_text, 0x1b) == null);
    try expect(std.mem.indexOfScalar(u8, async_text, 0x07) == null);
    try expect(std.mem.indexOf(u8, async_text, "invalid skill name") != null);
    provider.vtable.shutdown.?(provider.ctx);
}

test "SKL-MGT-001.I2 I6 detached import preview and async refresh update mode" {
    // @test(SKL-MGT-001.I2#46c6cc3f)
    // @test(SKL-MGT-001.I6#b3851556)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nsandboxOptions:\n  skills: readonly\n",
    });

    var gated = GatedSkillsBackend{
        .skills_json = "{\"store\":\"/tmp/store\",\"skills\":[\"pdf\"]}",
    };
    var router = try tui.router.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &TestPort.vtable },
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var bar = tui.status_bar.StatusBarState{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-demo",
        .writer = .{ .ctx = null, .writeFn = DummyOscWriter.write },
    });
    defer osc.deinit();
    var dummy_worker: sandbox.events.EventWorker = undefined;
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = gated.asBackend(),
        .worker = &dummy_worker,
        .sandbox_name = "claude-demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
        .local_sbxenv_path = local_path,
        .async_jobs = true,
    };
    var controller = SessionSkillsDialog.init(.{ .io = std.testing.io, .local_path = local_path });
    defer controller.deinit();
    const provider = controller.provider();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);

    provider.vtable.open.?(provider.ctx, &host, .secrets);
    try waitSkillsAtomic(&gated.list_entered, 1);
    gated.gate_list.store(true, .release);
    try tickSkillsUntilIdle(provider, &host, &controller);
    try expectEqual(manager.SkillsMode.readonly, controller.dialog.?.mode());

    // Esc while import_preview is in flight detaches the job and never reopens confirm_import.
    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = 'i' });
    try waitSkillsAtomic(&gated.import_entered, 1);
    provider.vtable.escapeSublayer.?(provider.ctx, &host, .secrets);
    try expect(controller.job != null and controller.job.?.detached);
    gated.gate_import.store(true, .release);
    try tickSkillsUntilIdle(provider, &host, &controller);
    try expectEqual(Layer.root, controller.dialog.?.layer);
    try expect(controller.dialog.?.pending_import_preview == null);
    try expect(controller.dialog.?.inlineError() == null);

    // Editing sbxenv.yaml and pressing r propagates the new mode through the async worker.
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nsandboxOptions:\n  skills: readwrite\n",
    });
    gated.gate_list.store(false, .release);
    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = 'r' });
    try waitSkillsAtomic(&gated.list_entered, 2);
    gated.gate_list.store(true, .release);
    try tickSkillsUntilIdle(provider, &host, &controller);
    try expectEqual(manager.SkillsMode.readwrite, controller.dialog.?.mode());
    try expect(provider.vtable.draw.?(provider.ctx, &host, rootWindow(&screen), .secrets));
    {
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try expect(std.mem.indexOf(u8, text, "Mode: [readwrite] (sbxenv.yaml)") != null);
    }

    // Close while import_preview is in flight also detaches without stale modal state.
    gated.gate_import.store(false, .release);
    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = 'i' });
    try waitSkillsAtomic(&gated.import_entered, 2);
    provider.vtable.close.?(provider.ctx, .secrets);
    try expect(controller.job != null and controller.job.?.detached);
    gated.gate_import.store(true, .release);
    try tickSkillsUntilIdle(provider, &host, &controller);
    try expectEqual(Layer.root, controller.dialog.?.layer);
    try expect(controller.dialog.?.pending_import_preview == null);
    try expect(controller.dialog.?.inlineError() == null);
    provider.vtable.shutdown.?(provider.ctx);
}

test "SKL-MGT-001.I8 TUI-NAV-001.I8 SkillsDialog Shift+Tab reverse-cycles add form fields with authz" {
    // @test(TUI-NAV-001.I8#020bb9bb)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\n" });
    var backend = TestBackend.init(allocator);
    const sx = backend.asBackend();
    var dialog = try SkillsDialog.init(allocator, std.testing.io, .{ .local_path = local_path });
    defer dialog.deinit();

    try expectEqual(Key.shift_tab, mapKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }).?);
    try expectEqual(Key.tab, mapKey(.{ .codepoint = vaxis.Key.tab }).?);

    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try expectEqual(Layer.add_form, dialog.layer);
    try expectEqual(AddField.repository, dialog.form.field);
    try dialog.handleKey(.shift_tab, .host_user_key, sx);
    try expectEqual(AddField.overwrite, dialog.form.field);
    try dialog.handleKey(.shift_tab, .host_user_key, sx);
    try expectEqual(AddField.skills_filter, dialog.form.field);
    try dialog.handleKey(.shift_tab, .host_user_key, sx);
    try expectEqual(AddField.repository, dialog.form.field);

    var renderer = SkillsDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.handleKey(.shift_tab, .host_user_key, sx);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    {
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try expect(std.mem.indexOf(u8, text, "> [ ] Overwrite existing (--force)") != null);
    }

    try dialog.handleKey(.tab, .host_user_key, sx);
    try expectEqual(AddField.repository, dialog.form.field);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try expectEqual(AddField.skills_filter, dialog.form.field);

    try expectError(
        error.ExplicitHostUserActionRequired,
        dialog.handleKey(.shift_tab, .daemon_event, sx),
    );
    try expectEqual(AddField.skills_filter, dialog.form.field);
}

test "REVIEW-BUG skills dialog validateAddInputs shows stale backend error" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var backend = TestBackend.init(allocator);
    backend.fail = true;
    backend.error_stderr = "old backend failure";
    var dialog = try SkillsDialog.init(allocator, std.testing.io, .{ .local_path = local_path });
    defer dialog.deinit();
    try std.testing.expectError(error.BackendFailed, dialog.loadFromBackend(backend.asBackend()));
    dialog.openAddForm();
    try dialog.handlePaste("-bad/repo", .host_user_key);
    try std.testing.expect(!dialog.validateAddInputs());
    const msg = dialog.inlineError() orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, msg, "old backend failure") == null);
    try std.testing.expectEqualStrings("invalid repository", msg);
}

test "REVIEW-BUG skills dialog shows success after post-mutation refresh failure" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var backend = TestBackend.init(allocator);
    backend.skills_json = "{bad";
    var dialog = try SkillsDialog.init(allocator, std.testing.io, .{ .local_path = local_path });
    defer dialog.deinit();
    dialog.openAddForm();
    try dialog.handlePaste("anthropics/skills", .host_user_key);
    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(@as(usize, 1), backend.add_calls);
    try std.testing.expect(dialog.inlineError() != null);
    try std.testing.expect(dialog.success() == null);
}

test "REVIEW-BUG skills dialog submits truncated overlong repository after overflow" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var backend = TestBackend.init(allocator);
    var dialog = try SkillsDialog.init(allocator, std.testing.io, .{ .local_path = local_path });
    defer dialog.deinit();
    dialog.openAddForm();
    var long_repo: [600]u8 = undefined;
    @memcpy(long_repo[0..6], "owner/");
    @memset(long_repo[6..], 'a');
    try dialog.handlePaste(&long_repo, .host_user_key);
    try std.testing.expect(dialog.inlineError() != null);
    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(@as(usize, 0), backend.add_calls);
}
