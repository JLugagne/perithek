const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");
const folders = @import("folders");
const tui = @import("tui");
const vaxis = @import("vaxis");
const manager = @import("manager.zig");

/// Normalized key input for the Secrets dialog state machine.
pub const Key = union(enum) {
    up,
    down,
    left,
    right,
    tab,
    escape,
    enter,
    backspace,
    char: u8,
};

/// Secret creation mode inside the Add form.
pub const AddMode = enum { static, command };

/// Focused field inside the Add form.
pub const AddField = enum { mode, service, command, refresh, secret };

/// Nested modal layer inside the Secrets dialog.
pub const Layer = enum { root, add_form, confirm_delete, confirm_overwrite };

/// Explicit error set for the Secrets dialog.
pub const Error = manager.Error || error{ExplicitHostUserActionRequired};

/// Fixed-capacity Add form state with a zeroing masked secret buffer.
pub const AddForm = struct {
    mode: AddMode = .static,
    field: AddField = .service,
    service_buf: [128]u8 = @splat(0),
    service_len: usize = 0,
    command_buf: [1024]u8 = @splat(0),
    command_len: usize = 0,
    refresh_buf: [32]u8 = @splat(0),
    refresh_len: usize = 0,
    secret: security.secret_buf.DefaultSecretBuffer = .{},

    pub fn service(self: *const AddForm) []const u8 {
        return self.service_buf[0..self.service_len];
    }

    pub fn command(self: *const AddForm) []const u8 {
        return self.command_buf[0..self.command_len];
    }

    pub fn refresh(self: *const AddForm) []const u8 {
        return self.refresh_buf[0..self.refresh_len];
    }

    pub fn wipeSecret(self: *AddForm) void {
        self.secret.wipe();
    }

    pub fn reset(self: *AddForm) void {
        self.wipeSecret();
        self.mode = .static;
        self.field = .service;
        @memset(&self.service_buf, 0);
        self.service_len = 0;
        @memset(&self.command_buf, 0);
        self.command_len = 0;
        @memset(&self.refresh_buf, 0);
        self.refresh_len = 0;
    }

    pub fn appendChar(self: *AddForm, ch: u8) error{SecretTooLong}!void {
        if (ch < 0x20 or ch > 0x7e) return;
        switch (self.field) {
            .service => {
                if (self.service_len < self.service_buf.len) {
                    self.service_buf[self.service_len] = ch;
                    self.service_len += 1;
                }
            },
            .command => {
                if (self.command_len < self.command_buf.len) {
                    self.command_buf[self.command_len] = ch;
                    self.command_len += 1;
                }
            },
            .refresh => {
                if (self.refresh_len < self.refresh_buf.len) {
                    self.refresh_buf[self.refresh_len] = ch;
                    self.refresh_len += 1;
                }
            },
            .secret => {
                if (self.secret.len >= self.secret.bytes.len) {
                    self.wipeSecret();
                    return error.SecretTooLong;
                }
                self.secret.bytes[self.secret.len] = ch;
                self.secret.len += 1;
            },
            .mode => {},
        }
    }

    pub fn backspace(self: *AddForm) void {
        switch (self.field) {
            .service => if (self.service_len > 0) {
                self.service_len -= 1;
                self.service_buf[self.service_len] = 0;
            },
            .command => if (self.command_len > 0) {
                self.command_len -= 1;
                self.command_buf[self.command_len] = 0;
            },
            .refresh => if (self.refresh_len > 0) {
                self.refresh_len -= 1;
                self.refresh_buf[self.refresh_len] = 0;
            },
            .secret => if (self.secret.len > 0) {
                self.secret.len -= 1;
                std.crypto.secureZero(u8, self.secret.bytes[self.secret.len .. self.secret.len + 1]);
            },
            .mode => {},
        }
    }

    pub fn toggleMode(self: *AddForm) void {
        self.wipeSecret();
        self.mode = switch (self.mode) {
            .static => .command,
            .command => .static,
        };
        self.field = .service;
    }
};

/// Sandbox-scoped Secrets modal state machine (`CRT-MGT-001`).
/// @implements(CRT-MGT-001.I1#1148288b)
/// @implements(CRT-MGT-001.I11#d08576d5)
/// @implements(SEC-AUT-001.I1#84559aa1)
pub const SecretsDialog = struct {
    allocator: std.mem.Allocator,
    manager: manager.Manager,
    selected: usize = 0,
    layer: Layer = .root,
    form: AddForm = .{},
    pending_delete_service: ?[]u8 = null,
    error_text: ?[]u8 = null,
    notice_text: ?[]u8 = null,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        sandbox_name: []const u8,
        options: manager.Options,
    ) Error!SecretsDialog {
        const mgr = try manager.Manager.init(allocator, io, sandbox_name, options);
        return .{
            .allocator = allocator,
            .manager = mgr,
        };
    }

    pub fn deinit(self: *SecretsDialog) void {
        self.clearPendingDelete();
        self.clearFeedback();
        self.form.reset();
        self.manager.deinit();
        self.* = undefined;
    }

    fn clearFeedback(self: *SecretsDialog) void {
        if (self.error_text) |text| self.allocator.free(text);
        if (self.notice_text) |text| self.allocator.free(text);
        self.error_text = null;
        self.notice_text = null;
    }

    fn clearError(self: *SecretsDialog) void {
        if (self.error_text) |text| self.allocator.free(text);
        self.error_text = null;
    }

    fn clearNotice(self: *SecretsDialog) void {
        if (self.notice_text) |text| self.allocator.free(text);
        self.notice_text = null;
    }

    fn clearPendingDelete(self: *SecretsDialog) void {
        if (self.pending_delete_service) |service| self.allocator.free(service);
        self.pending_delete_service = null;
    }

    fn setError(self: *SecretsDialog, text: []const u8) Error!void {
        const clean = security.display.sanitizeUiText(self.allocator, text) catch return error.OutOfMemory;
        if (self.error_text) |old| self.allocator.free(old);
        self.error_text = clean;
        self.clearNotice();
    }

    fn setErrorFmt(self: *SecretsDialog, comptime fmt: []const u8, args: anytype) Error!void {
        const raw = std.fmt.allocPrint(self.allocator, fmt, args) catch return error.OutOfMemory;
        defer self.allocator.free(raw);
        try self.setError(raw);
    }

    fn setNotice(self: *SecretsDialog, text: []const u8) Error!void {
        const clean = security.display.sanitizeUiText(self.allocator, text) catch return error.OutOfMemory;
        if (self.notice_text) |old| self.allocator.free(old);
        self.notice_text = clean;
        self.clearError();
    }

    fn setNoticeFmt(self: *SecretsDialog, comptime fmt: []const u8, args: anytype) Error!void {
        const raw = std.fmt.allocPrint(self.allocator, fmt, args) catch return error.OutOfMemory;
        defer self.allocator.free(raw);
        try self.setNotice(raw);
    }

    fn setManagerError(self: *SecretsDialog, err: manager.Error) Error!void {
        const detail = self.manager.lastErrorMessage();
        if (detail.len > 0) {
            try self.setError(detail);
        } else {
            try self.setError(manager.Manager.errorMessage(err));
        }
    }

    fn clampSelected(self: *SecretsDialog) void {
        const total = self.manager.count();
        if (total == 0) {
            self.selected = 0;
        } else if (self.selected >= total) {
            self.selected = total - 1;
        }
    }

    pub fn refreshFromBackend(self: *SecretsDialog, backend: sandbox.backend.SbxBackend) Error!void {
        self.clearError();
        self.clearNotice();
        self.clearPendingDelete();
        if (self.layer == .confirm_delete) self.layer = .root;
        self.manager.refreshFromBackend(backend) catch |err| {
            if (err == error.OutOfMemory) return err;
            try self.setManagerError(err);
            return err;
        };
        self.clampSelected();
    }

    pub fn loadFromBackend(self: *SecretsDialog, backend: sandbox.backend.SbxBackend) Error!void {
        try self.refreshFromBackend(backend);
    }

    pub fn count(self: *const SecretsDialog) usize {
        return self.manager.count();
    }

    pub fn entryAt(self: *const SecretsDialog, index: usize) ?*const sandbox.backend.SecretEntry {
        return self.manager.entryAt(index);
    }

    pub fn selectedEntry(self: *const SecretsDialog) ?*const sandbox.backend.SecretEntry {
        return self.manager.entryAt(self.selected);
    }

    pub fn inlineError(self: *const SecretsDialog) ?[]const u8 {
        return self.error_text;
    }

    pub fn notice(self: *const SecretsDialog) ?[]const u8 {
        return self.notice_text;
    }

    /// @implements(SEC-MEM-001.I1#40491d84)
    pub fn openAddForm(self: *SecretsDialog) void {
        self.clearFeedback();
        self.clearPendingDelete();
        self.form.reset();
        self.layer = .add_form;
    }

    fn moveUp(self: *SecretsDialog) void {
        if (self.selected > 0) self.selected -= 1;
    }

    fn moveDown(self: *SecretsDialog) void {
        if (self.selected + 1 < self.manager.count()) self.selected += 1;
    }

    fn openDeleteConfirm(self: *SecretsDialog) Error!void {
        self.clearError();
        const entry = self.selectedEntry() orelse return;
        if (manager.Manager.classify(entry) == .read_only) {
            try self.setError("refused: read-only secret entry");
            return;
        }
        const owned = self.allocator.dupe(u8, entry.name) catch return error.OutOfMemory;
        self.clearPendingDelete();
        self.pending_delete_service = owned;
        self.layer = .confirm_delete;
    }

    fn advanceAddField(self: *SecretsDialog) void {
        switch (self.form.field) {
            .mode => {
                self.form.toggleMode();
                self.form.field = .service;
            },
            .service => self.form.field = if (self.form.mode == .static) .secret else .command,
            .secret => self.form.field = .mode,
            .command => self.form.field = .refresh,
            .refresh => self.form.field = .mode,
        }
    }

    fn handleAddFormKey(self: *SecretsDialog, key: Key, backend: sandbox.backend.SbxBackend) Error!void {
        switch (key) {
            .escape => self.cancelSublayer(),
            .tab => self.advanceAddField(),
            .backspace => self.form.backspace(),
            .enter => try self.submitAdd(backend, false),
            .char => |ch| {
                if (self.form.field == .mode) {
                    switch (ch) {
                        ' ', 'm' => self.form.toggleMode(),
                        's' => {
                            if (self.form.mode != .static) {
                                self.form.wipeSecret();
                                self.form.mode = .static;
                                self.form.field = .service;
                            }
                        },
                        'c' => {
                            if (self.form.mode != .command) {
                                self.form.wipeSecret();
                                self.form.mode = .command;
                                self.form.field = .service;
                            }
                        },
                        else => {},
                    }
                } else {
                    self.form.appendChar(ch) catch |err| switch (err) {
                        error.SecretTooLong => {
                            try self.setError("secret value exceeds maximum capacity");
                        },
                    };
                }
            },
            .up, .down, .left, .right => {},
        }
    }

    fn submitAdd(self: *SecretsDialog, backend: sandbox.backend.SbxBackend, confirmed_overwrite: bool) Error!void {
        self.clearError();
        self.clearNotice();
        const service = self.form.service();
        const mode = self.form.mode;
        errdefer self.form.wipeSecret();
        const service_copy = self.allocator.dupe(u8, service) catch return error.OutOfMemory;
        defer self.allocator.free(service_copy);

        if (mode == .static) {
            security.input.validateServiceName(service_copy) catch {
                self.form.wipeSecret();
                try self.setError(manager.Manager.errorMessage(error.InvalidService));
                return;
            };
            if (self.form.secret.slice().len == 0) {
                self.form.wipeSecret();
                try self.setError(manager.Manager.errorMessage(error.EmptySecret));
                return;
            }
            if (self.manager.hasService(service_copy) and !confirmed_overwrite) {
                self.layer = .confirm_overwrite;
                return;
            }
            const result = self.manager.setStaticSecret(backend, service_copy, &self.form.secret, confirmed_overwrite);
            if (result) |outcome| {
                try self.finishAddSuccess(backend, service_copy, outcome);
            } else |err| {
                if (self.layer == .confirm_overwrite) {
                    self.form.reset();
                    self.layer = .root;
                } else {
                    self.form.wipeSecret();
                }
                try self.setManagerError(err);
            }
            return;
        }

        security.input.validateServiceName(service_copy) catch {
            self.form.wipeSecret();
            try self.setError(manager.Manager.errorMessage(error.InvalidService));
            return;
        };
        self.manager.validateCommand(self.form.command()) catch |err| {
            self.form.wipeSecret();
            try self.setError(manager.Manager.errorMessage(err));
            return;
        };
        const refresh = manager.Manager.resolveRefreshPolicy(self.form.refresh()) catch |err| {
            self.form.wipeSecret();
            try self.setError(manager.Manager.errorMessage(err));
            return;
        };
        if (self.manager.hasService(service_copy) and !confirmed_overwrite) {
            self.layer = .confirm_overwrite;
            return;
        }
        const command = self.form.command();
        const result = self.manager.setCommandSecret(backend, service_copy, command, refresh, confirmed_overwrite);
        if (result) |outcome| {
            try self.finishAddSuccess(backend, service_copy, outcome);
        } else |err| {
            if (self.layer == .confirm_overwrite) {
                self.form.reset();
                self.layer = .root;
            } else {
                self.form.wipeSecret();
            }
            try self.setManagerError(err);
        }
    }

    fn finishAddSuccess(self: *SecretsDialog, backend: sandbox.backend.SbxBackend, service: []const u8, outcome: manager.MutationOutcome) Error!void {
        self.form.reset();
        self.clearPendingDelete();
        self.layer = .root;
        self.refreshFromBackend(backend) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {},
        };
        if (outcome.local_persistence_failed) {
            try self.setNotice("warning: daemon state changed while local file persistence failed");
        } else if (outcome.template_still_declares) {
            try self.setNoticeFmt("warning: inherited template still declares secret '{s}'", .{service});
        }
    }

    fn handleDeleteConfirmKey(self: *SecretsDialog, key: Key, backend: sandbox.backend.SbxBackend) Error!void {
        switch (key) {
            .enter => try self.executeDelete(backend),
            .escape => self.cancelSublayer(),
            .char => |ch| switch (ch) {
                'y', 'Y' => try self.executeDelete(backend),
                'n', 'N' => self.cancelSublayer(),
                else => {},
            },
            .up, .down, .left, .right, .tab, .backspace => {},
        }
    }

    fn executeDelete(self: *SecretsDialog, backend: sandbox.backend.SbxBackend) Error!void {
        const service = self.pending_delete_service orelse {
            self.layer = .root;
            return;
        };
        const service_copy = self.allocator.dupe(u8, service) catch return error.OutOfMemory;
        defer self.allocator.free(service_copy);
        const result = self.manager.removeSecret(backend, service_copy);
        self.clearPendingDelete();
        self.layer = .root;
        if (result) |outcome| {
            self.refreshFromBackend(backend) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {},
            };
            if (outcome.local_persistence_failed) {
                try self.setNotice("warning: daemon state changed while local file persistence failed");
            } else if (outcome.template_still_declares) {
                try self.setNoticeFmt("warning: inherited template still declares secret '{s}'", .{service_copy});
            }
        } else |err| {
            try self.setManagerError(err);
        }
    }

    fn handleOverwriteConfirmKey(self: *SecretsDialog, key: Key, backend: sandbox.backend.SbxBackend) Error!void {
        switch (key) {
            .enter => try self.submitAdd(backend, true),
            .escape => self.cancelSublayer(),
            .char => |ch| switch (ch) {
                'y', 'Y' => try self.submitAdd(backend, true),
                'n', 'N' => self.cancelSublayer(),
                else => {},
            },
            .up, .down, .left, .right, .tab, .backspace => {},
        }
    }

    /// Handle one normalized key. Rejects non-host origins before any mutation.
    /// @implements(CRT-MGT-001.I11#d08576d5)
    /// @implements(SEC-AUT-001.I1#84559aa1)
    pub fn handleKey(
        self: *SecretsDialog,
        key: Key,
        origin: security.authz.Origin,
        backend: sandbox.backend.SbxBackend,
    ) Error!void {
        if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
        switch (self.layer) {
            .root => switch (key) {
                .up => {
                    self.moveUp();
                    self.clearError();
                },
                .down => {
                    self.moveDown();
                    self.clearError();
                },
                .char => |ch| switch (ch) {
                    'k' => {
                        self.moveUp();
                        self.clearError();
                    },
                    'j' => {
                        self.moveDown();
                        self.clearError();
                    },
                    'a' => self.openAddForm(),
                    'd' => try self.openDeleteConfirm(),
                    else => {},
                },
                .left, .right, .tab, .escape, .enter, .backspace => {},
            },
            .add_form => try self.handleAddFormKey(key, backend),
            .confirm_delete => try self.handleDeleteConfirmKey(key, backend),
            .confirm_overwrite => try self.handleOverwriteConfirmKey(key, backend),
        }
    }

    /// Paste printable text into the active Add form after host-user authorization.
    /// @implements(SEC-AUT-001.I1#84559aa1)
    /// @implements(SEC-MEM-001.I1#40491d84)
    pub fn handlePaste(self: *SecretsDialog, text: []const u8, origin: security.authz.Origin) Error!void {
        if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
        if (self.layer != .add_form) return;
        if (self.form.field == .mode) return;
        if (self.form.field == .secret) {
            var incoming: usize = 0;
            for (text) |ch| {
                if (ch >= 0x20 and ch <= 0x7e) incoming += 1;
            }
            if (incoming > self.form.secret.bytes.len - self.form.secret.len) {
                std.crypto.secureZero(u8, &self.form.secret.bytes);
                self.form.secret.len = 0;
                try self.setError("secret value exceeds maximum capacity");
                return;
            }
        }
        for (text) |ch| {
            if (ch < 0x20 or ch > 0x7e) continue;
            self.form.appendChar(ch) catch |err| switch (err) {
                error.SecretTooLong => {
                    try self.setError("secret value exceeds maximum capacity");
                    return;
                },
            };
        }
    }

    /// Cancel the active sub-form or confirmation and wipe any secret bytes.
    pub fn cancelSublayer(self: *SecretsDialog) void {
        self.clearPendingDelete();
        self.form.reset();
        self.clearFeedback();
        self.layer = .root;
    }

    /// Close the modal, wiping all form state and secret bytes.
    pub fn close(self: *SecretsDialog) void {
        self.cancelSublayer();
        self.selected = 0;
    }
};

/// `vaxis` renderer for the Secrets dialog with a persistent frame arena.
/// @implements(SEC-DSP-001.I1#537d2660)
pub const SecretsDialogRenderer = struct {
    arena: std.heap.ArenaAllocator,

    pub fn init(allocator: std.mem.Allocator) SecretsDialogRenderer {
        return .{ .arena = std.heap.ArenaAllocator.init(allocator) };
    }

    pub fn deinit(self: *SecretsDialogRenderer) void {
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

    /// Draw the Secrets dialog into `win` with a persistent frame arena.
    pub fn drawIntoWindow(self: *SecretsDialogRenderer, win: vaxis.Window, dialog: *const SecretsDialog) Error!void {
        if (win.width == 0 or win.height == 0) return;
        _ = self.arena.reset(.retain_capacity);
        const arena = self.arena.allocator();
        const bg = tui.tokens.dialog_bg_color;
        const fg = tui.tokens.text_primary;

        win.fill(.{
            .char = .{ .grapheme = " ", .width = 1 },
            .style = .{ .fg = fg.toVaxis(), .bg = bg.toVaxis() },
        });
        const is_confirm = dialog.layer == .confirm_delete or dialog.layer == .confirm_overwrite;
        const boundary = if (is_confirm) tui.tokens.danger_color else tui.tokens.dialog_border_color;
        drawBorder(win, boundary, bg);
        if (win.width < 6 or win.height < 4) return;

        const inner_x: u16 = 2;
        const inner_w: u16 = win.width - 4;
        if (inner_w == 0) return;
        switch (dialog.layer) {
            .root => try self.drawRoot(win, arena, dialog, inner_x, inner_w, bg),
            .add_form => try self.drawAddForm(win, arena, dialog, inner_x, inner_w, bg),
            .confirm_delete => try self.drawConfirmDelete(win, arena, dialog, inner_x, inner_w, bg),
            .confirm_overwrite => try self.drawConfirmOverwrite(win, arena, dialog, inner_x, inner_w, bg),
        }
    }

    fn drawRoot(
        self: *SecretsDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *const SecretsDialog,
        inner_x: u16,
        inner_w: u16,
        bg: tui.tokens.Rgb,
    ) Error!void {
        _ = self;
        const fg = tui.tokens.text_primary;
        const clean_sandbox = try cleanField(arena, dialog.manager.sandboxName());
        const has_footer = win.height >= 6;
        const has_status = win.height >= 7;
        const content_top: u16 = 2;
        const content_bottom: u16 = if (has_status) win.height - 3 else if (has_footer) win.height - 2 else win.height - 1;
        const rows: usize = if (content_bottom > content_top) content_bottom - content_top else 0;
        const total = dialog.count();
        const start = scrollStart(dialog.selected, total, rows);
        const title = if (total > rows and rows > 0) blk: {
            const end = @min(start + rows, total);
            break :blk std.fmt.allocPrint(arena, "Secrets [sandbox: {s}] {d}-{d} / {d}", .{ clean_sandbox, start + 1, end, total }) catch return error.OutOfMemory;
        } else std.fmt.allocPrint(arena, "Secrets [sandbox: {s}]", .{clean_sandbox}) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, 1, title, inner_w, fg, bg, true);
        if (content_top >= content_bottom) return;
        if (total == 0) {
            _ = drawCleanText(win, inner_x, content_top, "(no sandbox secrets)", inner_w, tui.tokens.text_secondary, bg, false);
        } else {
            const visible = @min(rows, total - start);
            for (0..visible) |offset| {
                const index = start + offset;
                const entry = dialog.entryAt(index).?;
                const selected = index == dialog.selected;
                const clean_name = try cleanField(arena, entry.name);
                const class = manager.Manager.classify(entry);
                const line = switch (class) {
                    .static_service => std.fmt.allocPrint(arena, "{s}{s}  static (stdin)", .{
                        if (selected) "> " else "  ",
                        clean_name,
                    }) catch return error.OutOfMemory,
                    .command_service => blk: {
                        const refresh_raw = if (entry.refresh) |r| (if (r.len > 0) r else "55m") else "55m";
                        const clean_refresh = try cleanField(arena, refresh_raw);
                        const clean_source = if (entry.source) |src| try cleanField(arena, src) else "-";
                        break :blk std.fmt.allocPrint(arena, "{s}{s}  cmd \u{00B7} refresh {s} \u{00B7} sbxenv.yaml \u{00B7} {s}", .{
                            if (selected) "> " else "  ",
                            clean_name,
                            clean_refresh,
                            clean_source,
                        }) catch return error.OutOfMemory;
                    },
                    .read_only => blk: {
                        const kind_raw = if (entry.type_name) |t| (if (t.len > 0) t else entry.kind) else entry.kind;
                        const clean_kind = try cleanField(arena, kind_raw);
                        const extra = if (entry.env) |env_name| try cleanField(arena, env_name) else "";
                        if (extra.len > 0) {
                            break :blk std.fmt.allocPrint(arena, "{s}{s}  read-only \u{00B7} {s} \u{00B7} {s}", .{
                                if (selected) "> " else "  ",
                                clean_name,
                                clean_kind,
                                extra,
                            }) catch return error.OutOfMemory;
                        }
                        break :blk std.fmt.allocPrint(arena, "{s}{s}  read-only \u{00B7} {s}", .{
                            if (selected) "> " else "  ",
                            clean_name,
                            clean_kind,
                        }) catch return error.OutOfMemory;
                    },
                };
                const row_fg = if (class == .read_only) tui.tokens.text_secondary else fg;
                const row: u16 = content_top + @as(u16, @intCast(offset));
                _ = drawCleanText(win, inner_x, row, line, inner_w, row_fg, bg, selected);
            }
        }
        if (has_status) {
            const status_row: u16 = win.height - 3;
            if (dialog.inlineError()) |text| {
                const clean = try cleanField(arena, text);
                _ = drawCleanText(win, inner_x, status_row, clean, inner_w, tui.tokens.danger_color, bg, true);
            } else if (dialog.notice()) |text| {
                const clean = try cleanField(arena, text);
                _ = drawCleanText(win, inner_x, status_row, clean, inner_w, tui.tokens.warning_color, bg, false);
            }
        }
        if (has_footer) {
            const footer_row: u16 = win.height - 2;
            _ = drawCleanText(
                win,
                inner_x,
                footer_row,
                "j/k move  a add  d delete  Esc close",
                inner_w,
                tui.tokens.text_secondary,
                bg,
                false,
            );
        }
    }

    fn drawAddForm(
        self: *SecretsDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *const SecretsDialog,
        inner_x: u16,
        inner_w: u16,
        bg: tui.tokens.Rgb,
    ) Error!void {
        _ = self;
        const fg = tui.tokens.text_primary;
        _ = drawCleanText(win, inner_x, 1, "Add Secret", inner_w, fg, bg, true);
        var row: u16 = 2;
        if (dialog.form.mode == .command) {
            _ = drawCleanText(
                win,
                inner_x,
                row,
                "Warning: command secret runs on the host via a shell.",
                inner_w,
                tui.tokens.warning_color,
                bg,
                true,
            );
            row += 1;
        }
        if (row + 1 >= win.height - 1) return;
        const mode_text = if (dialog.form.mode == .static) "static (stdin)" else "command (host shell)";
        const mode_prefix = if (dialog.form.field == .mode) "> " else "  ";
        const mode_line = std.fmt.allocPrint(arena, "{s}Mode: {s}", .{ mode_prefix, mode_text }) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, row, mode_line, inner_w, tui.tokens.dialog_border_color, bg, dialog.form.field == .mode);
        row += 1;
        if (row >= win.height - 1) return;
        const clean_service = try cleanField(arena, dialog.form.service());
        const service_line = std.fmt.allocPrint(arena, "{s}Service: {s}", .{
            if (dialog.form.field == .service) "> " else "  ",
            clean_service,
        }) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, row, service_line, inner_w, fg, bg, dialog.form.field == .service);
        row += 1;

        if (dialog.form.mode == .static) {
            if (row >= win.height - 1) return;
            const stars = arena.alloc(u8, dialog.form.secret.len) catch return error.OutOfMemory;
            @memset(stars, '*');
            const value_line = std.fmt.allocPrint(arena, "{s}Value: {s}", .{
                if (dialog.form.field == .secret) "> " else "  ",
                stars,
            }) catch return error.OutOfMemory;
            _ = drawCleanText(win, inner_x, row, value_line, inner_w, fg, bg, dialog.form.field == .secret);
        } else {
            if (row >= win.height - 1) return;
            const clean_command = try cleanField(arena, dialog.form.command());
            const command_line = std.fmt.allocPrint(arena, "{s}Command: {s}", .{
                if (dialog.form.field == .command) "> " else "  ",
                clean_command,
            }) catch return error.OutOfMemory;
            _ = drawCleanText(win, inner_x, row, command_line, inner_w, fg, bg, dialog.form.field == .command);
            row += 1;
            if (row >= win.height - 1) return;
            const refresh_raw = if (dialog.form.refresh().len > 0) dialog.form.refresh() else "55m (default)";
            const clean_refresh = try cleanField(arena, refresh_raw);
            const refresh_line = std.fmt.allocPrint(arena, "{s}Refresh: {s}", .{
                if (dialog.form.field == .refresh) "> " else "  ",
                clean_refresh,
            }) catch return error.OutOfMemory;
            _ = drawCleanText(win, inner_x, row, refresh_line, inner_w, fg, bg, dialog.form.field == .refresh);
        }

        if (win.height >= 6) {
            const footer_row: u16 = win.height - 2;
            if (win.height >= 7) {
                const status_row: u16 = win.height - 3;
                if (dialog.inlineError()) |text| {
                    const clean = try cleanField(arena, text);
                    _ = drawCleanText(win, inner_x, status_row, clean, inner_w, tui.tokens.danger_color, bg, true);
                }
            }
            _ = drawCleanText(
                win,
                inner_x,
                footer_row,
                "Tab next/toggle  Enter submit  Esc cancel",
                inner_w,
                tui.tokens.text_secondary,
                bg,
                false,
            );
        }
    }

    fn drawConfirmDelete(
        self: *SecretsDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *const SecretsDialog,
        inner_x: u16,
        inner_w: u16,
        bg: tui.tokens.Rgb,
    ) Error!void {
        _ = self;
        _ = drawCleanText(win, inner_x, 1, "Confirm Secret Deletion", inner_w, tui.tokens.danger_color, bg, true);
        if (win.height <= 4) return;
        const clean_service = try cleanField(arena, dialog.pending_delete_service orelse "");
        const line = std.fmt.allocPrint(arena, "Delete sandbox secret {s}?", .{clean_service}) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, 2, line, inner_w, tui.tokens.text_primary, bg, false);
        if (win.height >= 6) {
            _ = drawCleanText(win, inner_x, win.height - 2, "Enter/y confirm   Esc/n cancel", inner_w, tui.tokens.danger_color, bg, true);
        }
    }

    fn drawConfirmOverwrite(
        self: *SecretsDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *const SecretsDialog,
        inner_x: u16,
        inner_w: u16,
        bg: tui.tokens.Rgb,
    ) Error!void {
        _ = self;
        _ = drawCleanText(win, inner_x, 1, "Confirm Secret Overwrite", inner_w, tui.tokens.danger_color, bg, true);
        if (win.height <= 4) return;
        const clean_service = try cleanField(arena, dialog.form.service());
        const line = std.fmt.allocPrint(arena, "Secret {s} already exists in sandbox scope. Overwrite?", .{clean_service}) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, 2, line, inner_w, tui.tokens.text_primary, bg, false);
        _ = drawCleanText(win, inner_x, 3, "This will pass --force to sbx secret set.", inner_w, tui.tokens.danger_color, bg, false);
        if (win.height >= 6) {
            _ = drawCleanText(win, inner_x, win.height - 2, "Enter/y confirm   Esc/n cancel", inner_w, tui.tokens.danger_color, bg, true);
        }
    }
};

/// Session provider options captured by the composition root.
pub const SessionSecretsOptions = struct {
    io: std.Io,
    local_path: []const u8 = "./sbxenv.yaml",
    templates_dir: ?[]const u8 = null,
};

/// Session-scoped controller wiring the Secrets dialog into `tui.session`.
/// @implements(CRT-IN-001#0b6b1b00)
pub const SessionSecretsDialog = struct {
    io: std.Io,
    local_path_buf: [512]u8 = @splat(0),
    local_path_len: usize = 0,
    templates_dir_buf: [std.fs.max_path_bytes]u8 = @splat(0),
    templates_dir_len: usize = 0,
    has_templates_dir: bool = false,
    allocator: ?std.mem.Allocator = null,
    dialog: ?SecretsDialog = null,
    renderer: ?SecretsDialogRenderer = null,

    pub fn init(options: SessionSecretsOptions) SessionSecretsDialog {
        var self = SessionSecretsDialog{ .io = options.io };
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

    pub fn deinit(self: *SessionSecretsDialog) void {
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

    fn localPath(self: *const SessionSecretsDialog) []const u8 {
        return self.local_path_buf[0..self.local_path_len];
    }

    fn templatesDir(self: *const SessionSecretsDialog) ?[]const u8 {
        if (!self.has_templates_dir) return null;
        return self.templates_dir_buf[0..self.templates_dir_len];
    }

    fn allocatorFor(self: *SessionSecretsDialog, host: *tui.session.DialogHost) std.mem.Allocator {
        if (self.allocator == null) self.allocator = host.allocator;
        return host.allocator;
    }

    fn ensureDialog(self: *SessionSecretsDialog, host: *tui.session.DialogHost) Error!void {
        const alloc = self.allocatorFor(host);
        if (self.dialog) |*existing| {
            if (!std.mem.eql(u8, existing.manager.sandboxName(), host.sandbox_name)) {
                existing.deinit();
                self.dialog = null;
            }
        }
        if (self.dialog == null) {
            const local_path = if (host.local_sbxenv_path.len > 0) host.local_sbxenv_path else self.localPath();
            const templates_dir = host.templates_dir orelse self.templatesDir();
            self.dialog = try SecretsDialog.init(alloc, self.io, host.sandbox_name, .{
                .local_path = local_path,
                .templates_dir = templates_dir,
            });
            if (self.renderer == null) self.renderer = SecretsDialogRenderer.init(alloc);
        }
    }

    fn updateCount(self: *SessionSecretsDialog, host: *tui.session.DialogHost) void {
        const dialog = if (self.dialog) |*d| d else return;
        const count: u32 = @intCast(@min(dialog.count(), std.math.maxInt(u32)));
        var counts = host.menu_model.counts;
        counts.secret_count = count;
        host.menu_model.setCounts(counts);
    }

    fn open(self: *SessionSecretsDialog, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        if (kind != .secrets) return;
        self.ensureDialog(host) catch return;
        if (self.dialog) |*dialog| {
            dialog.loadFromBackend(host.backend) catch {};
            self.updateCount(host);
        }
    }

    fn close(self: *SessionSecretsDialog, kind: tui.focus.DialogKind) void {
        if (kind != .secrets) return;
        if (self.dialog) |*dialog| dialog.close();
    }

    fn key(self: *SessionSecretsDialog, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, vkey: vaxis.Key) void {
        if (kind != .secrets) return;
        self.ensureDialog(host) catch return;
        const mapped = mapKey(vkey) orelse return;
        if (self.dialog) |*dialog| {
            dialog.handleKey(mapped, .host_user_key, host.backend) catch {};
            self.updateCount(host);
        }
    }

    fn paste(self: *SessionSecretsDialog, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, text: []const u8) void {
        if (kind != .secrets) return;
        self.ensureDialog(host) catch return;
        if (self.dialog) |*dialog| {
            dialog.handlePaste(text, .host_user_key) catch {};
        }
    }

    fn draw(self: *SessionSecretsDialog, host: *tui.session.DialogHost, win: vaxis.Window, kind: tui.focus.DialogKind) bool {
        if (kind != .secrets) return false;
        self.ensureDialog(host) catch return false;
        if (self.renderer) |*renderer| {
            if (self.dialog) |*dialog| {
                renderer.drawIntoWindow(win, dialog) catch {};
                return true;
            }
        }
        return false;
    }

    fn layer(self: *SessionSecretsDialog, kind: tui.focus.DialogKind) tui.focus.DialogLayer {
        if (kind != .secrets) return .root;
        const dialog = if (self.dialog) |*d| d else return .root;
        return switch (dialog.layer) {
            .root => .root,
            .add_form => .sub_form,
            .confirm_delete, .confirm_overwrite => .confirm,
        };
    }

    fn escapeSublayer(self: *SessionSecretsDialog, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        _ = host;
        if (kind != .secrets) return;
        if (self.dialog) |*dialog| dialog.cancelSublayer();
    }

    /// Build the vtable hook handed to the composition root's provider composite.
    pub fn provider(self: *SessionSecretsDialog) tui.session.DialogProvider {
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
    };

    fn openVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        const self: *SessionSecretsDialog = @ptrCast(@alignCast(ctx.?));
        self.open(host, kind);
    }
    fn closeVtable(ctx: ?*anyopaque, kind: tui.focus.DialogKind) void {
        const self: *SessionSecretsDialog = @ptrCast(@alignCast(ctx.?));
        self.close(kind);
    }
    fn keyVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, vkey: vaxis.Key) void {
        const self: *SessionSecretsDialog = @ptrCast(@alignCast(ctx.?));
        self.key(host, kind, vkey);
    }
    fn pasteVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, text: []const u8) void {
        const self: *SessionSecretsDialog = @ptrCast(@alignCast(ctx.?));
        self.paste(host, kind, text);
    }
    fn eventVtable(_: ?*anyopaque, _: *tui.session.DialogHost, _: *const sandbox.backend.Event) void {}
    fn drawVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, win: vaxis.Window, kind: tui.focus.DialogKind) bool {
        const self: *SessionSecretsDialog = @ptrCast(@alignCast(ctx.?));
        return self.draw(host, win, kind);
    }
    fn layerVtable(ctx: ?*anyopaque, kind: tui.focus.DialogKind) tui.focus.DialogLayer {
        const self: *SessionSecretsDialog = @ptrCast(@alignCast(ctx.?));
        return self.layer(kind);
    }
    fn escapeVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        const self: *SessionSecretsDialog = @ptrCast(@alignCast(ctx.?));
        self.escapeSublayer(host, kind);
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
    if (vkey.codepoint == vaxis.Key.left) return .left;
    if (vkey.codepoint == vaxis.Key.right) return .right;
    if (vkey.codepoint == vaxis.Key.tab) return .tab;
    if (vkey.codepoint == vaxis.Key.escape) return .escape;
    if (vkey.codepoint == vaxis.Key.enter or vkey.codepoint == vaxis.Key.kp_enter) return .enter;
    if (vkey.codepoint == vaxis.Key.backspace) return .backspace;
    if (plainChar(vkey)) |ch| return .{ .char = ch };
    return null;
}

// ============================================================================
// Tests
// ============================================================================

fn readFixture(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
}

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

const default_secret_ls = "{\"secrets\":[],\"custom_secrets\":[],\"shadowed_services\":[],\"env_only_count\":0}";

const DialogBackend = struct {
    allocator: std.mem.Allocator,
    secrets_json: []const u8 = default_secret_ls,
    fail: bool = false,
    error_stderr: []const u8 = "",
    list_calls: usize = 0,
    set_calls: usize = 0,
    remove_calls: usize = 0,
    last_service_buf: [128]u8 = @splat(0),
    last_service_len: usize = 0,
    last_sandbox_buf: [128]u8 = @splat(0),
    last_sandbox_len: usize = 0,
    last_force: bool = false,
    had_secret_buffer: bool = false,
    last_secret_buf: [128]u8 = @splat(0),
    last_secret_len: usize = 0,
    last_command_buf: [512]u8 = @splat(0),
    last_command_len: usize = 0,
    last_refresh_buf: [64]u8 = @splat(0),
    last_refresh_len: usize = 0,

    fn init(allocator: std.mem.Allocator) DialogBackend {
        return .{ .allocator = allocator };
    }

    fn asBackend(self: *DialogBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn lastService(self: *const DialogBackend) []const u8 {
        return self.last_service_buf[0..self.last_service_len];
    }

    fn lastSandbox(self: *const DialogBackend) []const u8 {
        return self.last_sandbox_buf[0..self.last_sandbox_len];
    }

    fn lastSecret(self: *const DialogBackend) []const u8 {
        return self.last_secret_buf[0..self.last_secret_len];
    }

    fn lastCommand(self: *const DialogBackend) []const u8 {
        return self.last_command_buf[0..self.last_command_len];
    }

    fn lastRefresh(self: *const DialogBackend) []const u8 {
        return self.last_refresh_buf[0..self.last_refresh_len];
    }

    fn copy(dest: []u8, len: *usize, value: []const u8) void {
        const n = @min(dest.len, value.len);
        @memcpy(dest[0..n], value[0..n]);
        len.* = n;
    }

    fn makeError(self: *DialogBackend) sandbox.backend.BackendError {
        const stderr: ?[]u8 = if (self.error_stderr.len > 0)
            self.allocator.dupe(u8, self.error_stderr) catch null
        else
            null;
        return .{ .kind = .non_zero_exit, .exit_code = 1, .stderr = stderr };
    }

    fn listSecrets(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8) sandbox.backend.Outcome([]sandbox.backend.SecretEntry) {
        const self: *DialogBackend = @ptrCast(@alignCast(ctx));
        self.list_calls += 1;
        copy(&self.last_sandbox_buf, &self.last_sandbox_len, sandbox_name);
        if (self.fail) return .{ .err = self.makeError() };
        const items = sandbox.json_parsers.parseSecretLs(allocator, self.secrets_json) catch return .{ .err = .{ .kind = .malformed_json } };
        return .{ .ok = items };
    }

    fn setSecret(ctx: *anyopaque, allocator: std.mem.Allocator, service: []const u8, options: sandbox.backend.SetSecretOptions, secret: ?*security.secret_buf.DefaultSecretBuffer) sandbox.backend.Outcome(void) {
        _ = allocator;
        const self: *DialogBackend = @ptrCast(@alignCast(ctx));
        self.set_calls += 1;
        copy(&self.last_service_buf, &self.last_service_len, service);
        copy(&self.last_sandbox_buf, &self.last_sandbox_len, options.sandbox);
        self.last_force = options.force;
        if (options.command) |command| copy(&self.last_command_buf, &self.last_command_len, command);
        if (options.refresh) |refresh| copy(&self.last_refresh_buf, &self.last_refresh_len, refresh);
        if (secret) |buffer| {
            self.had_secret_buffer = true;
            copy(&self.last_secret_buf, &self.last_secret_len, buffer.slice());
        }
        if (self.fail) return .{ .err = self.makeError() };
        return .{ .ok = {} };
    }

    fn removeSecret(ctx: *anyopaque, allocator: std.mem.Allocator, service: []const u8, sandbox_name: []const u8) sandbox.backend.Outcome(void) {
        _ = allocator;
        const self: *DialogBackend = @ptrCast(@alignCast(ctx));
        self.remove_calls += 1;
        copy(&self.last_service_buf, &self.last_service_len, service);
        copy(&self.last_sandbox_buf, &self.last_sandbox_len, sandbox_name);
        if (self.fail) return .{ .err = self.makeError() };
        return .{ .ok = {} };
    }

    fn okVoid(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }

    fn respondApproval(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }

    fn listSandboxes(_: *anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.SandboxInfo) {
        _ = allocator;
        return .{ .ok = &.{} };
    }

    fn loadNetworkLog(_: *anyopaque, _: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.NetworkLogEntry) {
        return .{ .ok = &.{} };
    }

    fn listPolicies(_: *anyopaque, _: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.PolicyRule) {
        return .{ .ok = &.{} };
    }

    fn listApprovals(_: *anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.ApprovalRequest) {
        _ = allocator;
        return .{ .ok = &.{} };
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
        .allowNetwork = okVoid,
        .denyNetwork = okVoid,
        .removeNetworkRule = removeNetworkRule,
        .removeEnvironment = removeEnvironment,
        .runEnvironment = runEnvironment,
        .execEnvironment = execEnvironment,
        .streamEvents = streamEvents,
    };
};

fn typeText(dialog: *SecretsDialog, backend: sandbox.backend.SbxBackend, text: []const u8) !void {
    for (text) |ch| {
        try dialog.handleKey(.{ .char = ch }, .host_user_key, backend);
    }
}

test "CRT-MGT-001.I11 root keys navigate, open add form, refuse read-only delete, and confirm deletion" {
    // @test(CRT-MGT-001.I11#d08576d5)
    // @test(CRT-MGT-001.I1#1148288b)
    // @test(CRT-MGT-001.I8#606d672a)
    const allocator = std.testing.allocator;
    const legacy_json = try readFixture(allocator, "testdata/sbx/json/secret_ls.json");
    defer allocator.free(legacy_json);
    var backend = DialogBackend.init(allocator);
    backend.secrets_json = legacy_json;
    var dialog = try SecretsDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = "/nonexistent-sbxenv.yaml" });
    defer dialog.deinit();
    try dialog.loadFromBackend(backend.asBackend());
    try std.testing.expectEqual(@as(usize, 2), dialog.count());
    try std.testing.expectEqualStrings("anthropic", dialog.selectedEntry().?.name);

    try dialog.handleKey(.down, .host_user_key, backend.asBackend());
    try std.testing.expectEqualStrings("sbx_custom_placeholder", dialog.selectedEntry().?.name);
    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqual(@as(usize, 0), backend.remove_calls);
    try std.testing.expect(std.mem.indexOf(u8, dialog.inlineError().?, "read-only") != null);

    try dialog.handleKey(.up, .host_user_key, backend.asBackend());
    try std.testing.expectEqualStrings("anthropic", dialog.selectedEntry().?.name);
    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(Layer.confirm_delete, dialog.layer);
    try dialog.handleKey(.{ .char = 'n' }, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqual(@as(usize, 0), backend.remove_calls);

    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, backend.asBackend());
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(@as(usize, 1), backend.remove_calls);
    try std.testing.expectEqualStrings("anthropic", backend.lastService());
    try std.testing.expectEqualStrings("claude-demo", backend.lastSandbox());

    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(Layer.add_form, dialog.layer);
    try typeText(&dialog, backend.asBackend(), "github");
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(AddField.secret, dialog.form.field);
    try typeText(&dialog, backend.asBackend(), "tok");
    try std.testing.expectEqual(@as(usize, 3), dialog.form.secret.len);
    try dialog.handleKey(.backspace, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(@as(usize, 2), dialog.form.secret.len);
    try dialog.handleKey(.escape, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(dialog.form.secret.isWiped());
    try std.testing.expectEqual(@as(usize, 0), dialog.form.service_len);

    // j/k navigation and dialog close while a form is open wipe secret bytes.
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(@as(usize, 1), dialog.selected);
    try dialog.handleKey(.{ .char = 'k' }, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(@as(usize, 0), dialog.selected);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "github");
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "close-secret");
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, backend.asBackend());
    dialog.close();
    try std.testing.expect(dialog.form.secret.isWiped());
    try std.testing.expectEqual(Layer.root, dialog.layer);
}

test "CRT-MGT-001.I2 I3 static dialog flow masks input, confirms overwrite, and wipes on every exit" {
    // @test(CRT-MGT-001.I2#abbee7bd)
    // @test(CRT-MGT-001.I3#ba4d87bd)
    // @test(CRT-MGT-001.I10#7d935282)
    // @test(CRT-MGT-001.S2#1f5c96d0)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const original =
        \\schemaVersion: 1
        \\name: demo
        \\agent: claude
        \\workspace: .
        \\sandboxOptions:
        \\  writableEnvFiles: false
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });
    var backend = DialogBackend.init(allocator);
    var dialog = try SecretsDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.loadFromBackend(backend.asBackend());

    var renderer = SecretsDialogRenderer.init(allocator);
    defer renderer.deinit();
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "github");
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "s3cr3t");
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const text = try screenText(allocator, &screen);
    defer allocator.free(text);
    try std.testing.expect(std.mem.indexOf(u8, text, "s3cr3t") == null);
    try std.testing.expect(std.mem.indexOf(u8, text, "******") != null);
    try std.testing.expectEqual(@as(usize, 6), dialog.form.secret.len);

    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(@as(usize, 1), backend.set_calls);
    try std.testing.expectEqualStrings("github", backend.lastService());
    try std.testing.expectEqualStrings("claude-demo", backend.lastSandbox());
    try std.testing.expectEqualStrings("s3cr3t", backend.lastSecret());
    try std.testing.expect(!backend.last_force);
    try std.testing.expect(dialog.form.secret.isWiped());
    try std.testing.expectEqual(Layer.root, dialog.layer);
    const after = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(65536));
    defer allocator.free(after);
    try std.testing.expectEqualStrings(original, after);

    // Existing sandbox secret requires explicit overwrite confirmation before --force.
    backend.secrets_json =
        \\{"secrets":[{"scope":"sandbox","type":"service","name":"github","secret":"(stored)"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}
    ;
    try dialog.refreshFromBackend(backend.asBackend());
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "github");
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "next-token");
    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(Layer.confirm_overwrite, dialog.layer);
    try std.testing.expectEqual(@as(usize, 1), backend.set_calls);
    var confirm_screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer confirm_screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&confirm_screen), &dialog);
    try std.testing.expectEqual(tui.tokens.danger_color.toVaxis(), confirm_screen.readCell(0, 0).?.style.fg);
    try dialog.handleKey(.escape, .host_user_key, backend.asBackend());
    try std.testing.expect(dialog.form.secret.isWiped());
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqual(@as(usize, 1), backend.set_calls);

    // Confirm overwrite with y -> --force true and wipe.
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "github");
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "next-token");
    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(@as(usize, 2), backend.set_calls);
    try std.testing.expect(backend.last_force);
    try std.testing.expect(dialog.form.secret.isWiped());
    try std.testing.expectEqual(Layer.root, dialog.layer);
}

test "CRT-MGT-001.S3 I5 I6 command dialog flow warns, switches mode with Tab, and persists" {
    // @test(CRT-MGT-001.S3#811d5913)
    // @test(CRT-MGT-001.I5#79c2b638)
    // @test(CRT-MGT-001.I6#619c4b9b)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data =
        \\schemaVersion: 1
        \\name: demo
        \\agent: claude
        \\workspace: /tmp
        \\sandboxOptions:
        \\  writableEnvFiles: false
        \\secrets:
        \\  github:
        \\    ref: vault://github
        \\
        ,
    });
    var backend = DialogBackend.init(allocator);
    var dialog = try SecretsDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.loadFromBackend(backend.asBackend());

    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "github");
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(AddField.mode, dialog.form.field);
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(AddMode.command, dialog.form.mode);
    try std.testing.expectEqual(AddField.service, dialog.form.field);
    try std.testing.expectEqualStrings("github", dialog.form.service());
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(AddField.command, dialog.form.field);
    try typeText(&dialog, backend.asBackend(), "/usr/bin/true auth token");
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(AddField.refresh, dialog.form.field);
    try typeText(&dialog, backend.asBackend(), "30m");

    var renderer = SecretsDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const text = try screenText(allocator, &screen);
    defer allocator.free(text);
    try std.testing.expect(std.mem.indexOf(u8, text, "runs on the host via a shell") != null);

    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(@as(usize, 1), backend.set_calls);
    try std.testing.expectEqualStrings("github", backend.lastService());
    try std.testing.expectEqualStrings("claude-demo", backend.lastSandbox());
    try std.testing.expectEqualStrings("/usr/bin/true auth token", backend.lastCommand());
    try std.testing.expectEqualStrings("30m", backend.lastRefresh());
    try std.testing.expect(!backend.last_force);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    const after = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(65536));
    defer allocator.free(after);
    try std.testing.expect(std.mem.indexOf(u8, after, "command: /usr/bin/true auth token") != null);
    try std.testing.expect(std.mem.indexOf(u8, after, "refresh: 30m") != null);
    try std.testing.expect(std.mem.indexOf(u8, after, "ref:") == null);
}

test "CRT-MGT-001.S4 delete dialog flow confirms and removes local entry" {
    // @test(CRT-MGT-001.S4#0bc3b220)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data =
        \\schemaVersion: 1
        \\name: demo
        \\agent: claude
        \\workspace: .
        \\secrets:
        \\  openai:
        \\    command: /usr/bin/true
        \\
        ,
    });
    var backend = DialogBackend.init(allocator);
    backend.secrets_json =
        \\{"secrets":[{"scope":"sandbox","type":"service","name":"openai","secret":"(stored)"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}
    ;
    var dialog = try SecretsDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.loadFromBackend(backend.asBackend());
    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(Layer.confirm_delete, dialog.layer);
    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(@as(usize, 1), backend.remove_calls);
    try std.testing.expectEqualStrings("openai", backend.lastService());
    try std.testing.expectEqualStrings("claude-demo", backend.lastSandbox());
    try std.testing.expectEqual(Layer.root, dialog.layer);
    const after = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(65536));
    defer allocator.free(after);
    try std.testing.expect(std.mem.indexOf(u8, after, "openai:") == null);
}

test "CRT-MGT-001.E1 E2 E3 dialog errors wipe secret, sanitize backend errors, and warn on persistence failure" {
    // @test(CRT-MGT-001.E1#c123f216)
    // @test(CRT-MGT-001.E2#1d64364d)
    // @test(CRT-MGT-001.E3#596e6f86)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const original =
        \\schemaVersion: 1
        \\name: demo
        \\agent: claude
        \\workspace: /tmp
        \\sandboxOptions:
        \\  writableEnvFiles: false
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });
    var backend = DialogBackend.init(allocator);
    var dialog = try SecretsDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer dialog.deinit();
    try dialog.loadFromBackend(backend.asBackend());

    // Invalid service rejects inline, wipes buffer, zero backend calls.
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "Bad");
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "secret-value");
    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(@as(usize, 0), backend.set_calls);
    try std.testing.expect(dialog.form.secret.isWiped());
    try std.testing.expect(dialog.inlineError() != null);
    try std.testing.expectEqual(Layer.add_form, dialog.layer);

    // Empty static value rejects and wipes.
    try dialog.handleKey(.escape, .host_user_key, backend.asBackend());
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "github");
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(@as(usize, 0), backend.set_calls);
    try std.testing.expect(dialog.form.secret.isWiped());
    try std.testing.expectEqual(Layer.add_form, dialog.layer);

    // Backend failure sanitizes error, wipes secret, leaves local unchanged.
    backend.fail = true;
    backend.error_stderr = "boom \x1b[31mred\x07 \u{202E}hijack";
    try typeText(&dialog, backend.asBackend(), "sk-leak-me");
    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(@as(usize, 1), backend.set_calls);
    try std.testing.expect(dialog.form.secret.isWiped());
    const err_text = dialog.inlineError().?;
    try std.testing.expect(std.mem.indexOf(u8, err_text, "sk-leak-me") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, err_text, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, err_text, 0x07) == null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "\u{202E}") == null);
    const after_fail = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(65536));
    defer allocator.free(after_fail);
    try std.testing.expectEqualStrings(original, after_fail);

    // Persistence failure after backend success reports E3 warning notice.
    backend.fail = false;
    try dialog.handleKey(.escape, .host_user_key, backend.asBackend());
    const bad_local = try testAbsPath(&tmp, allocator, "missing_parent/sbxenv.yaml");
    defer allocator.free(bad_local);
    var bad_dialog = try SecretsDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = bad_local });
    defer bad_dialog.deinit();
    try bad_dialog.loadFromBackend(backend.asBackend());
    try bad_dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try typeText(&bad_dialog, backend.asBackend(), "github");
    try bad_dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try bad_dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try bad_dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try bad_dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try typeText(&bad_dialog, backend.asBackend(), "/usr/bin/true");
    try bad_dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try typeText(&bad_dialog, backend.asBackend(), "5m");
    try bad_dialog.handleKey(.enter, .host_user_key, backend.asBackend());
    try std.testing.expect(bad_dialog.notice() != null);
    try std.testing.expect(std.mem.indexOf(u8, bad_dialog.notice().?, "daemon state changed") != null);
    try std.testing.expect(std.mem.indexOf(u8, bad_dialog.notice().?, "persistence failed") != null);
    try std.testing.expectEqual(Layer.root, bad_dialog.layer);
}

test "CRT-MGT-001.I1 SEC-DSP-001 renderer sanitizes each field and never shows raw secret" {
    // @test(CRT-MGT-001.I1#1148288b)
    // @test(SEC-DSP-001.I1#537d2660)
    const allocator = std.testing.allocator;
    var backend = DialogBackend.init(allocator);
    backend.secrets_json =
        \\{"secrets":[{"scope":"sandbox","type":"service","name":"bad\u001b[31m\u001b]2;hijack\u0007\u202Esvc","kind":"command","source":"/usr/bin/true \u001b[31marg","refresh":"30m","secret":"(stored)"},{"scope":"sandbox","type":"service","name":"static-svc","secret":"(stored)"},{"scope":"sandbox","type":"oauth","name":"oauth-entry","kind":"static"}],"custom_secrets":[{"scope":"sandbox","env":"API_TOKEN","kind":"static"}],"shadowed_services":[],"env_only_count":0}
    ;
    var dialog = try SecretsDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = "/nonexistent-sbxenv.yaml" });
    defer dialog.deinit();
    try dialog.loadFromBackend(backend.asBackend());
    var renderer = SecretsDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqualStrings("\u{256D}", screen.readCell(0, 0).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{256E}", screen.readCell(119, 0).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{2570}", screen.readCell(0, 19).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{256F}", screen.readCell(119, 19).?.char.grapheme);
    try std.testing.expectEqualStrings(" ", screen.readCell(1, 1).?.char.grapheme);
    const text = try screenText(allocator, &screen);
    defer allocator.free(text);
    try std.testing.expect(std.mem.indexOf(u8, text, "badsvc") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "static-svc  static (stdin)") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "cmd \u{00B7} refresh 30m") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "oauth-entry  read-only \u{00B7} oauth") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "read-only") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "hijack") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, text, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, text, 0x07) == null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\u{202E}") == null);
    for (0..screen.height) |row| {
        for (0..screen.width) |col| {
            const cell = screen.readCell(@intCast(col), @intCast(row)).?;
            try std.testing.expect(std.mem.indexOfScalar(u8, cell.char.grapheme, '\n') == null);
            try std.testing.expect(std.mem.indexOfScalar(u8, cell.char.grapheme, '\r') == null);
        }
    }

    // Static Add form masks every typed character and never displays raw bytes.
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "github");
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "raw-secret-value");
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const form_text = try screenText(allocator, &screen);
    defer allocator.free(form_text);
    try std.testing.expect(std.mem.indexOf(u8, form_text, "raw-secret-value") == null);
    try std.testing.expect(std.mem.indexOf(u8, form_text, "****************") != null);
}

test "CRT-MGT-001 SEC-AUT-001 dialog rejects non-host origins before any state mutation" {
    // @test(CRT-MGT-001.I11#d08576d5)
    // @test(SEC-AUT-001.I1#84559aa1)
    const allocator = std.testing.allocator;
    var backend = DialogBackend.init(allocator);
    var dialog = try SecretsDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = "/nonexistent-sbxenv.yaml" });
    defer dialog.deinit();
    const before_layer = dialog.layer;
    const before_selected = dialog.selected;
    const origins = [_]security.authz.Origin{ .daemon_event, .agent_pty_output, .automatic_timer };
    for (origins) |origin| {
        try std.testing.expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.{ .char = 'a' }, origin, backend.asBackend()));
        try std.testing.expectEqual(before_layer, dialog.layer);
        try std.testing.expectEqual(before_selected, dialog.selected);
    }
    try std.testing.expectEqual(@as(usize, 0), backend.set_calls);
    try std.testing.expectEqual(@as(usize, 0), backend.remove_calls);
}

test "CRT-MGT-001.I3 typing and pasting over 4096 bytes wipes buffer with sanitized inline error" {
    // @test(CRT-MGT-001.I3#ba4d87bd)
    // @test(SEC-MEM-001.I1#40491d84)
    const allocator = std.testing.allocator;
    var backend = DialogBackend.init(allocator);
    var dialog = try SecretsDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = "/nonexistent-sbxenv.yaml" });
    defer dialog.deinit();
    try dialog.loadFromBackend(backend.asBackend());

    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "github");
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(AddField.secret, dialog.form.field);
    for (0..4096) |_| {
        try dialog.handleKey(.{ .char = 'T' }, .host_user_key, backend.asBackend());
    }
    try std.testing.expectEqual(@as(usize, 4096), dialog.form.secret.len);
    try dialog.handleKey(.{ .char = 'T' }, .host_user_key, backend.asBackend());
    try std.testing.expect(dialog.form.secret.isWiped());
    for (dialog.form.secret.bytes) |b| try std.testing.expectEqual(@as(u8, 0), b);
    try std.testing.expectEqualStrings("secret value exceeds maximum capacity", dialog.inlineError().?);
    try std.testing.expect(std.mem.indexOf(u8, dialog.inlineError().?, "TTTT") == null);

    try dialog.handleKey(.escape, .host_user_key, backend.asBackend());
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "github");
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    var over_capacity: [4097]u8 = undefined;
    for (&over_capacity, 0..) |*b, i| b.* = if (i % 2 == 0) 'P' else 'q';
    try dialog.handlePaste(&over_capacity, .host_user_key);
    try std.testing.expect(dialog.form.secret.isWiped());
    for (dialog.form.secret.bytes) |b| try std.testing.expectEqual(@as(u8, 0), b);
    try std.testing.expectEqualStrings("secret value exceeds maximum capacity", dialog.inlineError().?);
    try std.testing.expect(std.mem.indexOf(u8, dialog.inlineError().?, "PqPq") == null);

    try dialog.handleKey(.escape, .host_user_key, backend.asBackend());
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "github");
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    var exact_capacity: [4096]u8 = undefined;
    @memset(&exact_capacity, 'x');
    try dialog.handlePaste(&exact_capacity, .host_user_key);
    try std.testing.expectEqual(@as(usize, 4096), dialog.form.secret.len);
    try std.testing.expect(!dialog.form.secret.isWiped());
    try dialog.handlePaste("y", .host_user_key);
    try std.testing.expect(dialog.form.secret.isWiped());
    for (dialog.form.secret.bytes) |b| try std.testing.expectEqual(@as(u8, 0), b);
    try std.testing.expectEqualStrings("secret value exceeds maximum capacity", dialog.inlineError().?);
}

test "CRT-MGT-001 SEC-AUT-001 handlePaste rejects non-host origins with zero mutation" {
    // @test(SEC-AUT-001.I1#84559aa1)
    // @test(CRT-MGT-001.I11#d08576d5)
    const allocator = std.testing.allocator;
    var backend = DialogBackend.init(allocator);
    var dialog = try SecretsDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = "/nonexistent-sbxenv.yaml" });
    defer dialog.deinit();
    try dialog.loadFromBackend(backend.asBackend());
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "github");
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "keep");
    const before_len = dialog.form.secret.len;
    const before_service_len = dialog.form.service_len;
    const origins = [_]security.authz.Origin{ .daemon_event, .agent_pty_output, .automatic_timer };
    for (origins) |origin| {
        try std.testing.expectError(error.ExplicitHostUserActionRequired, dialog.handlePaste("injected", origin));
        try std.testing.expectEqual(Layer.add_form, dialog.layer);
        try std.testing.expectEqual(AddField.secret, dialog.form.field);
        try std.testing.expectEqualStrings("github", dialog.form.service());
        try std.testing.expectEqualStrings("keep", dialog.form.secret.slice());
        try std.testing.expectEqual(before_len, dialog.form.secret.len);
        try std.testing.expectEqual(before_service_len, dialog.form.service_len);
        try std.testing.expect(dialog.inlineError() == null);
    }
    dialog.close();
    try std.testing.expectError(error.ExplicitHostUserActionRequired, dialog.handlePaste("x", .daemon_event));
    try std.testing.expectEqual(Layer.root, dialog.layer);
}

test "CRT-MGT-001.E2 confirm-overwrite backend failure resets form and returns to root" {
    // @test(CRT-MGT-001.E2#1d64364d)
    // @test(CRT-MGT-001.I10#7d935282)
    const allocator = std.testing.allocator;
    var backend = DialogBackend.init(allocator);
    backend.secrets_json =
        \\{"secrets":[{"scope":"sandbox","type":"service","name":"github","secret":"(stored)"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}
    ;
    var dialog = try SecretsDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = "/nonexistent-sbxenv.yaml" });
    defer dialog.deinit();
    try dialog.loadFromBackend(backend.asBackend());
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "github");
    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
    try typeText(&dialog, backend.asBackend(), "overwrite-secret");
    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(Layer.confirm_overwrite, dialog.layer);
    try std.testing.expectEqual(@as(usize, 0), backend.set_calls);

    backend.fail = true;
    backend.error_stderr = "boom \x1b[31mred\x07";
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, backend.asBackend());
    try std.testing.expectEqual(@as(usize, 1), backend.set_calls);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqual(@as(usize, 0), dialog.form.service_len);
    try std.testing.expect(dialog.form.secret.isWiped());
    for (dialog.form.secret.bytes) |b| try std.testing.expectEqual(@as(u8, 0), b);
    const err_text = dialog.inlineError().?;
    try std.testing.expect(std.mem.indexOf(u8, err_text, "overwrite-secret") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, err_text, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, err_text, 0x07) == null);
}

test "SEC-DSP-001 unterminated OSC entry name keeps static and command row suffixes intact" {
    // @test(SEC-DSP-001.I1#537d2660)
    // @test(CRT-MGT-001.I1#1148288b)
    const allocator = std.testing.allocator;
    var backend = DialogBackend.init(allocator);
    backend.secrets_json =
        \\{"secrets":[{"scope":"sandbox","type":"service","name":"svc\u001b]2;spoof","secret":"(stored)"},{"scope":"sandbox","type":"service","name":"command-svc\u001b]2;spoof2","kind":"command","source":"/usr/bin/true","refresh":"30m","secret":"(stored)"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}
    ;
    var dialog = try SecretsDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = "/nonexistent-sbxenv.yaml" });
    defer dialog.deinit();
    try dialog.loadFromBackend(backend.asBackend());
    var renderer = SecretsDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const text = try screenText(allocator, &screen);
    defer allocator.free(text);
    try std.testing.expect(std.mem.indexOf(u8, text, "svc  static (stdin)") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "command-svc  cmd \u{00B7} refresh 30m") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "spoof") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, text, 0x1b) == null);
}

test "CRT-MGT-001.I3 property: dialog secret buffer wipes across randomized add-form lifecycle" {
    // @property(CRT-MGT-001.I3#ba4d87bd)
    // @test(CRT-MGT-001.I3#ba4d87bd)
    const testutil = @import("testutil");
    const Runner = struct {
        fn assertAllZero(dialog: *const SecretsDialog) !void {
            for (dialog.form.secret.bytes) |b| try std.testing.expectEqual(@as(u8, 0), b);
            try std.testing.expect(dialog.form.secret.isWiped());
        }

        fn openSecretField(dialog: *SecretsDialog, backend: sandbox.backend.SbxBackend, rng: std.Random) !void {
            try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend);
            const services = [_][]const u8{ "github", "openai", "anthropic" };
            try typeText(dialog, backend, services[rng.uintLessThan(usize, services.len)]);
            try dialog.handleKey(.tab, .host_user_key, backend);
        }

        fn check(allocator: std.mem.Allocator, rng: std.Random, iter: u32) !void {
            var backend = DialogBackend.init(allocator);
            var dialog = try SecretsDialog.init(allocator, std.testing.io, "claude-demo", .{ .local_path = "/nonexistent-sbxenv.yaml" });
            defer dialog.deinit();
            try dialog.loadFromBackend(backend.asBackend());

            try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
            const services = [_][]const u8{ "github", "openai", "anthropic" };
            try typeText(&dialog, backend.asBackend(), services[rng.uintLessThan(usize, services.len)]);
            try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
            const type_count = rng.intRangeAtMost(usize, 1, 48);
            for (0..type_count) |_| {
                const ch = rng.intRangeAtMost(u8, 0x21, 0x7e);
                try dialog.handleKey(.{ .char = ch }, .host_user_key, backend.asBackend());
            }
            const back_count = rng.intRangeAtMost(usize, 0, dialog.form.secret.len);
            for (0..back_count) |_| {
                const before = dialog.form.secret.len;
                try dialog.handleKey(.backspace, .host_user_key, backend.asBackend());
                try std.testing.expectEqual(before - 1, dialog.form.secret.len);
                try std.testing.expectEqual(@as(u8, 0), dialog.form.secret.bytes[before - 1]);
                for (dialog.form.secret.bytes[before - 1 ..]) |b| try std.testing.expectEqual(@as(u8, 0), b);
            }
            if (rng.boolean()) {
                if (dialog.form.secret.len == 0) {
                    try dialog.handleKey(.{ .char = 'q' }, .host_user_key, backend.asBackend());
                }
                const before_calls = backend.set_calls;
                try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
                try std.testing.expectEqual(before_calls + 1, backend.set_calls);
                try std.testing.expectEqual(Layer.root, dialog.layer);
                try assertAllZero(&dialog);
            } else {
                try dialog.handleKey(.escape, .host_user_key, backend.asBackend());
                try std.testing.expectEqual(Layer.root, dialog.layer);
                try assertAllZero(&dialog);
            }

            switch (iter % 8) {
                0 => {
                    try openSecretField(&dialog, backend.asBackend(), rng);
                    try typeText(&dialog, backend.asBackend(), "mode-secret");
                    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
                    try std.testing.expectEqual(AddField.mode, dialog.form.field);
                    try dialog.handleKey(.{ .char = 'c' }, .host_user_key, backend.asBackend());
                    try std.testing.expectEqual(AddMode.command, dialog.form.mode);
                    try assertAllZero(&dialog);
                    try dialog.handleKey(.escape, .host_user_key, backend.asBackend());
                },
                1 => {
                    try openSecretField(&dialog, backend.asBackend(), rng);
                    try typeText(&dialog, backend.asBackend(), "esc-secret");
                    try dialog.handleKey(.escape, .host_user_key, backend.asBackend());
                    try std.testing.expectEqual(Layer.root, dialog.layer);
                    try assertAllZero(&dialog);
                },
                2 => {
                    const before_calls = backend.set_calls;
                    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
                    try typeText(&dialog, backend.asBackend(), "Bad");
                    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
                    try typeText(&dialog, backend.asBackend(), "invalid-svc-secret");
                    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
                    try std.testing.expectEqual(before_calls, backend.set_calls);
                    try std.testing.expectEqual(Layer.add_form, dialog.layer);
                    try std.testing.expect(dialog.inlineError() != null);
                    try assertAllZero(&dialog);
                    try dialog.handleKey(.escape, .host_user_key, backend.asBackend());
                },
                3 => {
                    try openSecretField(&dialog, backend.asBackend(), rng);
                    const secret_len = rng.intRangeAtMost(usize, 1, 16);
                    for (0..secret_len) |_| {
                        const ch = rng.intRangeAtMost(u8, 0x21, 0x7e);
                        try dialog.handleKey(.{ .char = ch }, .host_user_key, backend.asBackend());
                    }
                    backend.fail = true;
                    backend.error_stderr = "backend exploded";
                    const before_calls = backend.set_calls;
                    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
                    try std.testing.expectEqual(before_calls + 1, backend.set_calls);
                    try std.testing.expectEqual(Layer.add_form, dialog.layer);
                    try std.testing.expect(dialog.inlineError() != null);
                    try assertAllZero(&dialog);
                    backend.fail = false;
                    backend.error_stderr = "";
                    try dialog.handleKey(.escape, .host_user_key, backend.asBackend());
                },
                4 => {
                    backend.secrets_json =
                        \\{"secrets":[{"scope":"sandbox","type":"service","name":"github","secret":"(stored)"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}
                    ;
                    try dialog.refreshFromBackend(backend.asBackend());
                    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, backend.asBackend());
                    try typeText(&dialog, backend.asBackend(), "github");
                    try dialog.handleKey(.tab, .host_user_key, backend.asBackend());
                    try typeText(&dialog, backend.asBackend(), "overwrite-secret");
                    try dialog.handleKey(.enter, .host_user_key, backend.asBackend());
                    try std.testing.expectEqual(Layer.confirm_overwrite, dialog.layer);
                    try dialog.handleKey(.escape, .host_user_key, backend.asBackend());
                    try std.testing.expectEqual(Layer.root, dialog.layer);
                    try assertAllZero(&dialog);
                },
                5 => {
                    try openSecretField(&dialog, backend.asBackend(), rng);
                    try typeText(&dialog, backend.asBackend(), "pre-paste");
                    var big: [4097]u8 = undefined;
                    for (&big, 0..) |*b, i| b.* = if ((i + iter) % 2 == 0) 'A' else 'b';
                    try dialog.handlePaste(&big, .host_user_key);
                    try assertAllZero(&dialog);
                    try std.testing.expectEqualStrings("secret value exceeds maximum capacity", dialog.inlineError().?);
                    try dialog.handleKey(.escape, .host_user_key, backend.asBackend());
                },
                6 => {
                    try openSecretField(&dialog, backend.asBackend(), rng);
                    for (0..4097) |_| {
                        try dialog.handleKey(.{ .char = 'Z' }, .host_user_key, backend.asBackend());
                    }
                    try assertAllZero(&dialog);
                    try std.testing.expectEqualStrings("secret value exceeds maximum capacity", dialog.inlineError().?);
                    try dialog.handleKey(.escape, .host_user_key, backend.asBackend());
                },
                7 => {
                    try openSecretField(&dialog, backend.asBackend(), rng);
                    try typeText(&dialog, backend.asBackend(), "close-secret");
                    dialog.close();
                    try std.testing.expectEqual(Layer.root, dialog.layer);
                    try assertAllZero(&dialog);
                },
                else => unreachable,
            }
            dialog.close();
            try assertAllZero(&dialog);
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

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

test "CRT-IN-001 SessionSecretsDialog provider opens, keys, draws, closes and updates badge" {
    // @test(CRT-IN-001#0b6b1b00)
    // @test(CRT-MGT-001.I11#d08576d5)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data =
        \\schemaVersion: 1
        \\name: demo
        \\agent: claude
        \\workspace: /tmp
        \\sandboxOptions:
        \\  writableEnvFiles: false
        \\
        ,
    });
    var backend = DialogBackend.init(allocator);
    backend.secrets_json =
        \\{"secrets":[{"scope":"claude-demo","type":"service","name":"anthropic","secret":"(stored)"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}
    ;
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
    };
    var controller = SessionSecretsDialog.init(.{
        .io = std.testing.io,
        .local_path = local_path,
        .templates_dir = null,
    });
    defer controller.deinit();
    const provider = controller.provider();

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    provider.vtable.open.?(provider.ctx, &host, .secrets);
    try std.testing.expectEqual(@as(usize, 1), backend.list_calls);
    try std.testing.expectEqual(@as(u32, 1), router.menu_model.counts.secret_count);
    try std.testing.expectEqual(tui.focus.DialogLayer.root, provider.vtable.layer.?(provider.ctx, .secrets));
    try std.testing.expect(!provider.vtable.draw.?(provider.ctx, &host, rootWindow(&screen), .network));

    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = 'a' });
    try std.testing.expectEqual(tui.focus.DialogLayer.sub_form, provider.vtable.layer.?(provider.ctx, .secrets));
    provider.vtable.paste.?(provider.ctx, &host, .secrets, "github");
    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = vaxis.Key.tab });
    provider.vtable.paste.?(provider.ctx, &host, .secrets, "paste-secret");
    try std.testing.expect(provider.vtable.draw.?(provider.ctx, &host, rootWindow(&screen), .secrets));
    const text = try screenText(allocator, &screen);
    defer allocator.free(text);
    try std.testing.expect(std.mem.indexOf(u8, text, "paste-secret") == null);
    try std.testing.expect(std.mem.indexOf(u8, text, "************") != null);
    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = vaxis.Key.enter });
    try std.testing.expectEqual(@as(usize, 1), backend.set_calls);
    try std.testing.expectEqualStrings("paste-secret", backend.lastSecret());
    try std.testing.expectEqual(tui.focus.DialogLayer.root, provider.vtable.layer.?(provider.ctx, .secrets));

    provider.vtable.key.?(provider.ctx, &host, .secrets, .{ .codepoint = 'd' });
    try std.testing.expectEqual(tui.focus.DialogLayer.confirm, provider.vtable.layer.?(provider.ctx, .secrets));
    provider.vtable.escapeSublayer.?(provider.ctx, &host, .secrets);
    try std.testing.expectEqual(tui.focus.DialogLayer.root, provider.vtable.layer.?(provider.ctx, .secrets));
    provider.vtable.close.?(provider.ctx, .secrets);
    try std.testing.expect(controller.dialog.?.form.secret.isWiped());
}

test "CRT-IN-001 SessionSecretsDialog prefers host local_sbxenv_path and templates_dir" {
    // @test(CRT-IN-001#0b6b1b00)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    const host_local = try testAbsPath(&tmp, allocator, "host-sbxenv.yaml");
    defer allocator.free(host_local);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "host-sbxenv.yaml",
        .data = "schemaVersion: 1\nagent: claude\nworkspace: .\n",
    });
    const host_templates = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(host_templates);
    var backend = DialogBackend.init(allocator);
    backend.secrets_json =
        \\{"secrets":[{"scope":"claude-demo","type":"service","name":"anthropic","secret":"(stored)"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}
    ;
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
        .local_sbxenv_path = host_local,
        .templates_dir = host_templates,
    };
    var controller = SessionSecretsDialog.init(.{
        .io = std.testing.io,
        .local_path = "/ignored/sbxenv.yaml",
        .templates_dir = null,
    });
    defer controller.deinit();
    const provider = controller.provider();
    provider.vtable.open.?(provider.ctx, &host, .secrets);
    try std.testing.expect(controller.dialog != null);
    try std.testing.expectEqualStrings(host_local, controller.dialog.?.manager.local_path);
    try std.testing.expect(controller.dialog.?.manager.templates_dir != null);
    try std.testing.expectEqualStrings(host_templates, controller.dialog.?.manager.templates_dir.?);
}

test "CRT-MGT-001 mapKey resolves shifted vaxis keys" {
    // @test(CRT-MGT-001.I11#d08576d5)
    try std.testing.expectEqual(Key.up, mapKey(.{ .codepoint = vaxis.Key.up }).?);
    try std.testing.expectEqual(Key.down, mapKey(.{ .codepoint = vaxis.Key.down }).?);
    try std.testing.expectEqual(Key.tab, mapKey(.{ .codepoint = vaxis.Key.tab }).?);
    try std.testing.expectEqual(Key.enter, mapKey(.{ .codepoint = vaxis.Key.enter }).?);
    try std.testing.expectEqual(Key.escape, mapKey(.{ .codepoint = vaxis.Key.escape }).?);
    try std.testing.expectEqual(Key{ .char = 'a' }, mapKey(.{ .codepoint = 'a' }).?);
    try std.testing.expectEqual(Key{ .char = 'a' }, mapKey(.{ .codepoint = 'a', .shifted_codepoint = 'A' }).?);
    try std.testing.expect(mapKey(.{ .codepoint = 0, .shifted_codepoint = 'A' }) == null);
    try std.testing.expectEqual(Key{ .char = 'A' }, mapKey(.{ .codepoint = 'a', .shifted_codepoint = 'A', .mods = .{ .shift = true } }).?);
    try std.testing.expectEqual(Key{ .char = 'S' }, mapKey(.{ .codepoint = 's', .mods = .{ .shift = true } }).?);
    try std.testing.expectEqual(Key{ .char = 'j' }, mapKey(.{ .codepoint = 0, .text = "j" }).?);
}
