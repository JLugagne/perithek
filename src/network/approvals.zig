const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");
const tui = @import("tui");

/// Explicit error set for approval store operations.
pub const Error = error{
    OutOfMemory,
    ExplicitHostUserActionRequired,
    InvalidApprovalId,
    InvalidOptionId,
    BackendFailed,
};

/// Outcome of an approval response attempt.
pub const ActionOutcome = enum {
    responded,
    inline_notice,
    backend_error,
};

/// Aggregate outcome of a batched approve/dismiss action.
pub const BatchOutcome = struct {
    attempted: usize = 0,
    succeeded: usize = 0,
    failed: usize = 0,
};

/// One open approval with its currently selected grant option index.
pub const ApprovalItem = struct {
    request: sandbox.backend.ApprovalRequest,
    selected_grant: usize = 0,

    /// Approval request identifier.
    pub fn id(self: *const ApprovalItem) []const u8 {
        return self.request.id;
    }

    /// Approval request title.
    pub fn title(self: *const ApprovalItem) []const u8 {
        return self.request.title;
    }

    /// Sandbox name owning this approval, if present.
    pub fn sandboxName(self: *const ApprovalItem) ?[]const u8 {
        return self.request.sandbox_name;
    }
};

const ResponseMode = enum { grant, dismiss };

/// Public response mode used by async approval response planning.
pub const RespondMode = enum { grant, dismiss };

/// One validated approval target prepared on the UI thread for background execution.
pub const RespondTarget = struct {
    id: []u8,
    option_id: ?[]u8 = null,
    title: []u8,
    skip_reason: ?[]const u8 = null,
    validation_error: bool = false,

    pub fn deinit(self: *RespondTarget, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        if (self.option_id) |opt| allocator.free(opt);
        allocator.free(self.title);
        self.* = undefined;
    }
};

/// Prepared single or batch approval response plan executed off the UI thread.
pub const RespondPlan = struct {
    mode: RespondMode,
    is_batch: bool,
    targets: std.ArrayListUnmanaged(RespondTarget) = .empty,

    pub fn deinit(self: *RespondPlan, allocator: std.mem.Allocator) void {
        for (self.targets.items) |*target| target.deinit(allocator);
        self.targets.deinit(allocator);
        self.* = .{ .mode = self.mode, .is_batch = self.is_batch };
    }
};

/// Result of executing a `RespondPlan` on a background thread.
pub const RespondResult = struct {
    mode: RespondMode,
    is_batch: bool,
    attempted: usize = 0,
    succeeded: usize = 0,
    failed: usize = 0,
    had_error: bool = false,
    responded_ids: std.ArrayListUnmanaged([]u8) = .empty,
    first_detail: ?[]u8 = null,
    refreshed_items: ?[]sandbox.backend.ApprovalRequest = null,

    pub fn deinit(self: *RespondResult, allocator: std.mem.Allocator) void {
        for (self.responded_ids.items) |id| allocator.free(id);
        self.responded_ids.deinit(allocator);
        if (self.first_detail) |detail| allocator.free(detail);
        if (self.refreshed_items) |items| {
            sandbox.backend.freeItems(sandbox.backend.ApprovalRequest, allocator, items);
        }
        self.* = .{ .mode = self.mode, .is_batch = self.is_batch };
    }
};

fn setFirstDetail(allocator: std.mem.Allocator, out: *RespondResult, text: []const u8) void {
    if (out.first_detail == null) {
        out.first_detail = allocator.dupe(u8, text) catch null;
    }
}

fn executeRespondPlanInternal(
    allocator: std.mem.Allocator,
    backend: ?sandbox.backend.SbxBackend,
    plan: *const RespondPlan,
    progress: ?*tui.loader.Progress,
) RespondResult {
    var out = RespondResult{
        .mode = plan.mode,
        .is_batch = plan.is_batch,
        .attempted = plan.targets.items.len,
    };
    const verb: []const u8 = if (plan.mode == .grant) "Approving" else "Dismissing";

    for (plan.targets.items, 0..) |*target, idx| {
        if (target.skip_reason) |reason| {
            out.failed += 1;
            if (target.validation_error) out.had_error = true;
            setFirstDetail(allocator, &out, reason);
            continue;
        }
        const opt_id = target.option_id orelse {
            out.failed += 1;
            continue;
        };
        if (security.input.validateApprovalId(target.id)) |_| {
            if (security.input.validateOptionId(opt_id)) |_| {} else |_| {
                out.failed += 1;
                out.had_error = true;
                setFirstDetail(allocator, &out, "invalid option identifier");
                continue;
            }
        } else |_| {
            out.failed += 1;
            out.had_error = true;
            setFirstDetail(allocator, &out, "invalid approval identifier");
            continue;
        }
        const be = backend orelse {
            out.failed += 1;
            continue;
        };
        if (progress) |p| {
            const label = if (target.title.len > 0) target.title else target.id;
            if (plan.targets.items.len > 1) {
                p.setFmt("{s} {d}/{d}: {s}...", .{ verb, idx + 1, plan.targets.items.len, label });
            } else {
                p.setFmt("{s} {s}...", .{ verb, label });
            }
        }
        switch (be.respondApproval(allocator, target.id, opt_id)) {
            .ok => {
                out.succeeded += 1;
                const id_copy = allocator.dupe(u8, target.id) catch null;
                if (id_copy) |copy| {
                    out.responded_ids.append(allocator, copy) catch allocator.free(copy);
                }
            },
            .err => |be_val| {
                var be_err = be_val;
                defer be_err.deinit(allocator);
                out.failed += 1;
                out.had_error = true;
                if (out.first_detail == null) {
                    const stderr = be_err.sanitizedStderr();
                    out.first_detail = if (stderr.len > 0)
                        std.fmt.allocPrint(allocator, "approval response failed: {s}: {s}", .{ be_err.summary(), stderr }) catch null
                    else
                        std.fmt.allocPrint(allocator, "approval response failed: {s}", .{be_err.summary()}) catch null;
                }
            },
        }
    }

    if (out.had_error) {
        if (backend) |be| {
            if (progress) |p| p.set("Refreshing open approvals...");
            switch (be.listApprovals(allocator)) {
                .ok => |items| out.refreshed_items = items,
                .err => |be_val| {
                    var be_err = be_val;
                    be_err.deinit(allocator);
                },
            }
        }
    }
    return out;
}

/// Execute a prepared `RespondPlan` against `backend`, publishing live step
/// descriptions to `progress` without touching any dialog UI state.
pub fn executeRespondPlan(
    allocator: std.mem.Allocator,
    backend: sandbox.backend.SbxBackend,
    plan: *const RespondPlan,
    progress: ?*tui.loader.Progress,
) RespondResult {
    return executeRespondPlanInternal(allocator, backend, plan, progress);
}

const OptionTokenClass = struct {
    has_dismiss: bool = false,
    has_non_dismiss: bool = false,
};

fn classifyOptionToken(token: []const u8, class: *OptionTokenClass) void {
    const grant_or_negation_tokens = [_][]const u8{
        "allow",
        "approve",
        "grant",
        "permit",
        "accept",
        "non",
        "not",
        "no",
        "override",
    };
    for (grant_or_negation_tokens) |keyword| {
        if (std.ascii.eqlIgnoreCase(token, keyword)) {
            class.has_non_dismiss = true;
            return;
        }
    }
    const dismiss_tokens = [_][]const u8{ "dismiss", "deny", "reject", "decline", "cancel" };
    for (dismiss_tokens) |keyword| {
        if (std.ascii.eqlIgnoreCase(token, keyword)) {
            class.has_dismiss = true;
            return;
        }
    }
}

fn classifyOptionText(text: []const u8, class: *OptionTokenClass) void {
    var token_start: ?usize = null;
    for (text, 0..) |c, index| {
        if (std.ascii.isAlphanumeric(c)) {
            if (token_start == null) token_start = index;
        } else if (token_start) |start| {
            classifyOptionToken(text[start..index], class);
            token_start = null;
        }
    }
    if (token_start) |start| classifyOptionToken(text[start..], class);
}

/// True when an offered option is a dismiss/deny/reject/decline/cancel choice
/// whose id and label tokens contain no grant or negation override token.
/// @implements(NET-APR-001.I2#0a683dc0)
pub fn isDismissOption(option: *const sandbox.backend.ApprovalOption) bool {
    var class = OptionTokenClass{};
    classifyOptionText(option.id, &class);
    classifyOptionText(option.label, &class);
    return !class.has_non_dismiss and class.has_dismiss;
}

/// Count of grant options offered by an approval.
pub fn grantOptionCount(request: *const sandbox.backend.ApprovalRequest) usize {
    var count: usize = 0;
    for (request.options) |*option| {
        if (!isDismissOption(option)) count += 1;
    }
    return count;
}

/// Return the `grant_index`-th offered grant option, or null.
pub fn nthGrantOption(request: *const sandbox.backend.ApprovalRequest, grant_index: usize) ?*const sandbox.backend.ApprovalOption {
    var seen: usize = 0;
    for (request.options) |*option| {
        if (isDismissOption(option)) continue;
        if (seen == grant_index) return option;
        seen += 1;
    }
    return null;
}

/// Return the dismiss option offered by an approval, or null.
pub fn dismissOption(request: *const sandbox.backend.ApprovalRequest) ?*const sandbox.backend.ApprovalOption {
    for (request.options) |*option| {
        if (isDismissOption(option)) return option;
    }
    return null;
}

/// Approval inspection and explicit host-user response state (`NET-APR-001`).
/// Owns filtered approvals for one active sandbox and never invokes mutating
/// backend calls without explicit `.host_user_key` authorization and validation.
/// @implements(NET-APR-001#68209b08)
/// @implements(NET-APR-001.I1#e781e5c2)
/// @implements(NET-APR-001.I2#0a683dc0)
/// @implements(NET-APR-001.I3#c1d58a35)
/// @implements(NET-APR-001.I4#ff40903b)
/// @implements(NET-APR-001.I5#48c99ef5)
/// @implements(NET-APR-001.I6#76784fe6)
/// @implements(NET-APR-001.E1#de6b5000)
pub const ApprovalStore = struct {
    allocator: std.mem.Allocator,
    sandbox_name: []u8,
    items: std.ArrayListUnmanaged(ApprovalItem) = .empty,
    selected: usize = 0,
    checked_ids: std.ArrayListUnmanaged([]u8) = .empty,
    notice_text: ?[]u8 = null,
    error_text: ?[]u8 = null,
    success_text: ?[]u8 = null,
    responses: u64 = 0,
    counter_updates: u64 = 0,
    consumed_counter_updates: u64 = 0,

    /// Initialize an empty store bound to `sandbox_name`.
    pub fn init(allocator: std.mem.Allocator, sandbox_name: []const u8) Error!ApprovalStore {
        const owned_name = allocator.dupe(u8, sandbox_name) catch return error.OutOfMemory;
        return .{
            .allocator = allocator,
            .sandbox_name = owned_name,
        };
    }

    /// Free approvals, checklist marks, feedback strings and the sandbox name.
    pub fn deinit(self: *ApprovalStore) void {
        self.freeItems();
        self.freeChecked();
        self.clearFeedback();
        self.allocator.free(self.sandbox_name);
        self.* = undefined;
    }

    fn freeItems(self: *ApprovalStore) void {
        for (self.items.items) |*item| item.request.deinit(self.allocator);
        self.items.deinit(self.allocator);
        self.items = .empty;
    }

    fn freeChecked(self: *ApprovalStore) void {
        for (self.checked_ids.items) |id| self.allocator.free(id);
        self.checked_ids.deinit(self.allocator);
        self.checked_ids = .empty;
    }

    fn clearFeedback(self: *ApprovalStore) void {
        if (self.notice_text) |text| {
            self.allocator.free(text);
            self.notice_text = null;
        }
        if (self.error_text) |text| {
            self.allocator.free(text);
            self.error_text = null;
        }
        if (self.success_text) |text| {
            self.allocator.free(text);
            self.success_text = null;
        }
    }

    fn replaceFeedback(
        self: *ApprovalStore,
        success_raw: ?[]const u8,
        error_raw: ?[]const u8,
        notice_raw: ?[]const u8,
    ) Error!void {
        var clean_success: ?[]u8 = null;
        errdefer if (clean_success) |text| self.allocator.free(text);
        if (success_raw) |text| {
            clean_success = security.display.sanitizeUiText(self.allocator, text) catch return error.OutOfMemory;
        }
        var clean_error: ?[]u8 = null;
        errdefer if (clean_error) |text| self.allocator.free(text);
        if (error_raw) |text| {
            clean_error = security.display.sanitizeUiText(self.allocator, text) catch return error.OutOfMemory;
        }
        var clean_notice: ?[]u8 = null;
        errdefer if (clean_notice) |text| self.allocator.free(text);
        if (notice_raw) |text| {
            clean_notice = security.display.sanitizeUiText(self.allocator, text) catch return error.OutOfMemory;
        }
        self.clearFeedback();
        self.success_text = clean_success;
        self.error_text = clean_error;
        self.notice_text = clean_notice;
    }

    fn setInlineNotice(self: *ApprovalStore, text: []const u8) Error!void {
        try self.replaceFeedback(null, null, text);
    }

    fn setInlineError(self: *ApprovalStore, text: []const u8) Error!void {
        try self.replaceFeedback(null, text, null);
    }

    fn setSuccess(self: *ApprovalStore, text: []const u8) Error!void {
        try self.replaceFeedback(text, null, null);
    }

    fn setBackendError(self: *ApprovalStore, prefix: []const u8, be: *const sandbox.backend.BackendError) Error!void {
        const stderr = be.sanitizedStderr();
        const raw = if (stderr.len > 0)
            std.fmt.allocPrint(self.allocator, "{s}: {s}: {s}", .{ prefix, be.summary(), stderr }) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(self.allocator, "{s}: {s}", .{ prefix, be.summary() }) catch return error.OutOfMemory;
        defer self.allocator.free(raw);
        try self.setInlineError(raw);
    }

    fn adoptFiltered(self: *ApprovalStore, owned: []sandbox.backend.ApprovalRequest) Error!void {
        var new_items: std.ArrayListUnmanaged(ApprovalItem) = .empty;
        new_items.ensureTotalCapacity(self.allocator, owned.len) catch {
            sandbox.backend.freeItems(sandbox.backend.ApprovalRequest, self.allocator, owned);
            return error.OutOfMemory;
        };
        for (owned) |request| {
            var selected_grant: usize = 0;
            for (self.items.items) |*old_item| {
                if (std.mem.eql(u8, old_item.id(), request.id)) {
                    selected_grant = old_item.selected_grant;
                    break;
                }
            }
            new_items.appendAssumeCapacity(.{ .request = request, .selected_grant = selected_grant });
        }
        if (owned.len > 0) self.allocator.free(owned);
        self.freeItems();
        self.items = new_items;
        if (self.items.items.len == 0) {
            self.selected = 0;
        } else if (self.selected >= self.items.items.len) {
            self.selected = self.items.items.len - 1;
        }
        self.pruneChecked();
    }

    fn pruneChecked(self: *ApprovalStore) void {
        var write: usize = 0;
        for (self.checked_ids.items) |id| {
            var keep = false;
            for (self.items.items) |*item| {
                if (std.mem.eql(u8, item.id(), id)) {
                    keep = true;
                    break;
                }
            }
            if (keep) {
                self.checked_ids.items[write] = id;
                write += 1;
            } else {
                self.allocator.free(id);
            }
        }
        self.checked_ids.items.len = write;
    }

    fn findItemIndex(self: *const ApprovalStore, id: []const u8) ?usize {
        for (self.items.items, 0..) |*item, index| {
            if (std.mem.eql(u8, item.id(), id)) return index;
        }
        return null;
    }

    fn removeCheckedId(self: *ApprovalStore, id: []const u8) bool {
        for (self.checked_ids.items, 0..) |checked, index| {
            if (std.mem.eql(u8, checked, id)) {
                _ = self.checked_ids.orderedRemove(index);
                self.allocator.free(checked);
                return true;
            }
        }
        return false;
    }

    fn removeItemById(self: *ApprovalStore, id: []const u8) bool {
        const index = self.findItemIndex(id) orelse return false;
        var removed = self.items.orderedRemove(index);
        removed.request.deinit(self.allocator);
        if (self.items.items.len == 0) {
            self.selected = 0;
        } else if (self.selected >= self.items.items.len) {
            self.selected = self.items.items.len - 1;
        }
        return true;
    }

    /// True when the approval with `id` has a multi-select checklist mark.
    pub fn isChecked(self: *const ApprovalStore, id: []const u8) bool {
        for (self.checked_ids.items) |checked| {
            if (std.mem.eql(u8, checked, id)) return true;
        }
        return false;
    }

    /// True when the approval at `index` is marked in the checklist.
    pub fn isCheckedAt(self: *const ApprovalStore, index: usize) bool {
        const item = self.itemAt(index) orelse return false;
        return self.isChecked(item.id());
    }

    /// Number of approval IDs currently marked.
    pub fn checkedCount(self: *const ApprovalStore) usize {
        return self.checked_ids.items.len;
    }

    /// Clear every checklist mark.
    pub fn clearChecked(self: *ApprovalStore) void {
        for (self.checked_ids.items) |id| self.allocator.free(id);
        self.checked_ids.items.len = 0;
    }

    /// Space: toggle the checklist mark on the currently focused approval.
    pub fn toggleCheckedSelected(self: *ApprovalStore) Error!void {
        const item = self.selectedItem() orelse return;
        if (self.removeCheckedId(item.id())) return;
        const copy = self.allocator.dupe(u8, item.id()) catch return error.OutOfMemory;
        errdefer self.allocator.free(copy);
        self.checked_ids.append(self.allocator, copy) catch return error.OutOfMemory;
    }

    /// Shift+A: mark all pending approvals, or clear all when every row is marked.
    pub fn toggleCheckAll(self: *ApprovalStore) Error!void {
        if (self.items.items.len == 0) {
            self.clearChecked();
            return;
        }
        var all_checked = true;
        for (self.items.items) |*item| {
            if (!self.isChecked(item.id())) {
                all_checked = false;
                break;
            }
        }
        if (all_checked) {
            self.clearChecked();
            return;
        }
        const start_len = self.checked_ids.items.len;
        var missing: usize = 0;
        for (self.items.items) |*item| {
            if (!self.isChecked(item.id())) missing += 1;
        }
        self.checked_ids.ensureUnusedCapacity(self.allocator, missing) catch return error.OutOfMemory;
        for (self.items.items) |*item| {
            if (self.isChecked(item.id())) continue;
            const copy = self.allocator.dupe(u8, item.id()) catch {
                while (self.checked_ids.items.len > start_len) {
                    const popped = self.checked_ids.pop().?;
                    self.allocator.free(popped);
                }
                return error.OutOfMemory;
            };
            self.checked_ids.appendAssumeCapacity(copy);
        }
    }

    /// Active sandbox name this store is filtered to.
    pub fn activeSandbox(self: *const ApprovalStore) []const u8 {
        return self.sandbox_name;
    }

    /// Number of open approvals for the active sandbox.
    pub fn count(self: *const ApprovalStore) usize {
        return self.items.items.len;
    }

    /// Currently selected approval row index.
    pub fn selectedIndex(self: *const ApprovalStore) usize {
        return self.selected;
    }

    /// Approval at `index`, or null.
    pub fn itemAt(self: *const ApprovalStore, index: usize) ?*const ApprovalItem {
        if (index >= self.items.items.len) return null;
        return &self.items.items[index];
    }

    /// Currently selected approval, or null when empty.
    pub fn selectedItem(self: *const ApprovalStore) ?*const ApprovalItem {
        return self.itemAt(self.selected);
    }

    /// Sanitized inline notice shown in the dialog, if any.
    pub fn notice(self: *const ApprovalStore) ?[]const u8 {
        return self.notice_text;
    }

    /// Sanitized inline error shown in the dialog, if any.
    pub fn inlineError(self: *const ApprovalStore) ?[]const u8 {
        return self.error_text;
    }

    /// Sanitized green confirmation banner shown in the dialog, if any.
    pub fn success(self: *const ApprovalStore) ?[]const u8 {
        return self.success_text;
    }

    /// Set a sanitized green confirmation banner (e.g., after quick-allow).
    pub fn setExternalSuccess(self: *ApprovalStore, text: []const u8) Error!void {
        try self.setSuccess(text);
    }

    /// Set a sanitized inline error banner (e.g., after async load failure).
    pub fn setExternalError(self: *ApprovalStore, text: []const u8) Error!void {
        try self.setInlineError(text);
    }

    /// Clear inline feedback banners.
    pub fn clearExternalFeedback(self: *ApprovalStore) void {
        self.clearFeedback();
    }

    /// Number of successful approval responses.
    pub fn responseCount(self: *const ApprovalStore) u64 {
        return self.responses;
    }

    /// Monotonic counter of successful responses requiring status bar / OSC 2 refresh.
    pub fn counterUpdates(self: *const ApprovalStore) u64 {
        return self.counter_updates;
    }

    /// Returns true once per reported counter update.
    pub fn consumeCounterUpdate(self: *ApprovalStore) bool {
        if (self.consumed_counter_updates == self.counter_updates) return false;
        self.consumed_counter_updates = self.counter_updates;
        return true;
    }

    /// Replace approvals from an owned slice, filtering strictly to the active sandbox.
    /// Consumes `owned` on both success and error paths.
    /// @implements(NET-APR-001.I1#e781e5c2)
    pub fn replaceFromOwnedApprovals(self: *ApprovalStore, owned: []sandbox.backend.ApprovalRequest) Error!void {
        const filtered = sandbox.resync.filterActiveApprovals(self.allocator, owned, self.sandbox_name) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.BackendFailed,
        };
        try self.adoptFiltered(filtered);
    }

    /// Load open approvals via `SbxBackend.listApprovals` (JSON parser path) and
    /// filter strictly to the active sandbox.
    /// @implements(NET-APR-001.I1#e781e5c2)
    /// @implements(NET-APR-001.I2#0a683dc0)
    pub fn loadFromBackend(self: *ApprovalStore, backend: sandbox.backend.SbxBackend) Error!void {
        switch (backend.listApprovals(self.allocator)) {
            .ok => |items| {
                const filtered = sandbox.resync.filterActiveApprovals(self.allocator, items, self.sandbox_name) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.BackendFailed,
                };
                try self.adoptFiltered(filtered);
            },
            .err => |be_val| {
                var be = be_val;
                defer be.deinit(self.allocator);
                try self.setBackendError("approval list failed", &be);
                return error.BackendFailed;
            },
        }
    }

    /// Sync approvals from `EventWorker.cloneApprovals`, filtering strictly to the
    /// active sandbox as defense in depth.
    /// @implements(NET-APR-001.I1#e781e5c2)
    pub fn syncFromEventWorker(self: *ApprovalStore, worker: *sandbox.events.EventWorker) Error!void {
        const cloned = worker.cloneApprovals(self.allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.BackendFailed,
        };
        try self.replaceFromOwnedApprovals(cloned);
    }

    /// Move approval selection toward the head (k / Up).
    pub fn moveUp(self: *ApprovalStore) void {
        if (self.items.items.len == 0) {
            self.selected = 0;
            return;
        }
        if (self.selected > 0) self.selected -= 1;
    }

    /// Move approval selection toward the tail (j / Down).
    pub fn moveDown(self: *ApprovalStore) void {
        if (self.items.items.len == 0) {
            self.selected = 0;
            return;
        }
        if (self.selected + 1 < self.items.items.len) self.selected += 1;
    }

    /// Move approval selection by `delta` rows, clamped to valid bounds.
    pub fn moveBy(self: *ApprovalStore, delta: isize) void {
        if (self.items.items.len == 0) {
            self.selected = 0;
            return;
        }
        const last: isize = @intCast(self.items.items.len - 1);
        const current: isize = @intCast(self.selected);
        self.selected = @intCast(std.math.clamp(current + delta, 0, last));
    }

    /// Selected grant option for the selected approval, or null.
    pub fn selectedGrantOption(self: *const ApprovalStore) ?*const sandbox.backend.ApprovalOption {
        const item = self.selectedItem() orelse return null;
        const grant_count = grantOptionCount(&item.request);
        if (grant_count == 0) return null;
        return nthGrantOption(&item.request, item.selected_grant % grant_count);
    }

    /// Cycle selected grant option forward (Right).
    pub fn cycleGrantNext(self: *ApprovalStore) void {
        if (self.selected >= self.items.items.len) return;
        const item = &self.items.items[self.selected];
        const grant_count = grantOptionCount(&item.request);
        if (grant_count <= 1) {
            item.selected_grant = 0;
            return;
        }
        item.selected_grant = (item.selected_grant + 1) % grant_count;
    }

    /// Cycle selected grant option backward (Left).
    pub fn cycleGrantPrev(self: *ApprovalStore) void {
        if (self.selected >= self.items.items.len) return;
        const item = &self.items.items[self.selected];
        const grant_count = grantOptionCount(&item.request);
        if (grant_count <= 1) {
            item.selected_grant = 0;
            return;
        }
        item.selected_grant = (item.selected_grant + grant_count - 1) % grant_count;
    }

    fn respondSelected(
        self: *ApprovalStore,
        backend: sandbox.backend.SbxBackend,
        origin: security.authz.Origin,
        mode: ResponseMode,
    ) Error!ActionOutcome {
        _ = security.authz.authorize(origin, .approval_response) catch return error.ExplicitHostUserActionRequired;
        if (self.selected >= self.items.items.len) {
            try self.setInlineNotice("no approval selected");
            return .inline_notice;
        }
        const item = &self.items.items[self.selected];
        const option = switch (mode) {
            .grant => self.selectedGrantOption() orelse {
                try self.setInlineNotice("no grant option offered");
                return .inline_notice;
            },
            .dismiss => dismissOption(&item.request) orelse {
                try self.setInlineNotice("no dismiss option offered");
                return .inline_notice;
            },
        };
        security.input.validateApprovalId(item.request.id) catch {
            try self.setInlineError("invalid approval identifier");
            return error.InvalidApprovalId;
        };
        security.input.validateOptionId(option.id) catch {
            try self.setInlineError("invalid option identifier");
            return error.InvalidOptionId;
        };
        const id_copy = self.allocator.dupe(u8, item.request.id) catch return error.OutOfMemory;
        defer self.allocator.free(id_copy);
        self.clearFeedback();

        switch (backend.respondApproval(self.allocator, item.request.id, option.id)) {
            .ok => {
                _ = self.removeCheckedId(id_copy);
                var removed = self.items.orderedRemove(self.selected);
                removed.request.deinit(self.allocator);
                if (self.items.items.len == 0) {
                    self.selected = 0;
                } else if (self.selected >= self.items.items.len) {
                    self.selected = self.items.items.len - 1;
                }
                self.responses +|= 1;
                self.counter_updates +|= 1;
                const summary = std.fmt.allocPrint(
                    self.allocator,
                    "\u{2713} {s} {s}",
                    .{ if (mode == .grant) "Approved" else "Dismissed", id_copy },
                ) catch return error.OutOfMemory;
                defer self.allocator.free(summary);
                try self.setSuccess(summary);
                return .responded;
            },
            .err => |be_val| {
                var be = be_val;
                defer be.deinit(self.allocator);
                try self.setBackendError("approval response failed", &be);
                self.refreshAfterFailure(backend);
                return .backend_error;
            },
        }
    }

    fn refreshAfterFailure(self: *ApprovalStore, backend: sandbox.backend.SbxBackend) void {
        switch (backend.listApprovals(self.allocator)) {
            .ok => |items| {
                const filtered = sandbox.resync.filterActiveApprovals(self.allocator, items, self.sandbox_name) catch return;
                self.adoptFiltered(filtered) catch |log_err| security.log.warn("failed to adopt filtered approvals", log_err);
            },
            .err => |be_val| {
                var be = be_val;
                be.deinit(self.allocator);
            },
        }
    }

    /// Approve the selected approval with its selected grant option (y).
    /// @implements(NET-APR-001.I3#c1d58a35)
    /// @implements(NET-APR-001.I4#ff40903b)
    /// @implements(NET-APR-001.I5#48c99ef5)
    /// @implements(NET-APR-001.I6#76784fe6)
    /// @implements(NET-APR-001.E1#de6b5000)
    pub fn approveSelected(self: *ApprovalStore, backend: sandbox.backend.SbxBackend, origin: security.authz.Origin) Error!ActionOutcome {
        return self.respondSelected(backend, origin, .grant);
    }

    /// Dismiss the selected approval with its dismiss option (x).
    /// @implements(NET-APR-001.I3#c1d58a35)
    /// @implements(NET-APR-001.I4#ff40903b)
    /// @implements(NET-APR-001.I5#48c99ef5)
    /// @implements(NET-APR-001.I6#76784fe6)
    /// @implements(NET-APR-001.E1#de6b5000)
    pub fn dismissSelected(self: *ApprovalStore, backend: sandbox.backend.SbxBackend, origin: security.authz.Origin) Error!ActionOutcome {
        return self.respondSelected(backend, origin, .dismiss);
    }

    /// Approve every checked approval (or the focused approval when none are
    /// checked), invoking `respondApproval` individually for each in list order.
    /// @implements(NET-APR-001.I3#c1d58a35)
    /// @implements(NET-APR-001.I4#ff40903b)
    /// @implements(NET-APR-001.S3#9520b95c)
    pub fn approveBatch(self: *ApprovalStore, backend: sandbox.backend.SbxBackend, origin: security.authz.Origin) Error!BatchOutcome {
        return self.respondBatch(backend, origin, .grant);
    }

    /// Dismiss every checked approval (or the focused approval when none are
    /// checked), invoking `respondApproval` individually for each in list order.
    /// @implements(NET-APR-001.I3#c1d58a35)
    /// @implements(NET-APR-001.I4#ff40903b)
    pub fn dismissBatch(self: *ApprovalStore, backend: sandbox.backend.SbxBackend, origin: security.authz.Origin) Error!BatchOutcome {
        return self.respondBatch(backend, origin, .dismiss);
    }

    fn respondBatch(
        self: *ApprovalStore,
        backend: sandbox.backend.SbxBackend,
        origin: security.authz.Origin,
        mode: ResponseMode,
    ) Error!BatchOutcome {
        _ = security.authz.authorize(origin, .approval_response) catch return error.ExplicitHostUserActionRequired;
        self.pruneChecked();
        if (self.checked_ids.items.len == 0) {
            const outcome = try self.respondSelected(backend, origin, mode);
            return switch (outcome) {
                .responded => .{ .attempted = 1, .succeeded = 1, .failed = 0 },
                .inline_notice, .backend_error => .{ .attempted = 1, .succeeded = 0, .failed = 1 },
            };
        }

        var target_ids: std.ArrayListUnmanaged([]u8) = .empty;
        defer {
            for (target_ids.items) |id| self.allocator.free(id);
            target_ids.deinit(self.allocator);
        }
        for (self.items.items) |*item| {
            if (!self.isChecked(item.id())) continue;
            const copy = self.allocator.dupe(u8, item.id()) catch return error.OutOfMemory;
            target_ids.append(self.allocator, copy) catch {
                self.allocator.free(copy);
                return error.OutOfMemory;
            };
        }
        if (target_ids.items.len == 0) {
            const outcome = try self.respondSelected(backend, origin, mode);
            return switch (outcome) {
                .responded => .{ .attempted = 1, .succeeded = 1, .failed = 0 },
                .inline_notice, .backend_error => .{ .attempted = 1, .succeeded = 0, .failed = 1 },
            };
        }

        const succeeded_flags = self.allocator.alloc(bool, target_ids.items.len) catch return error.OutOfMemory;
        defer self.allocator.free(succeeded_flags);
        @memset(succeeded_flags, false);

        var succeeded: usize = 0;
        var failed: usize = 0;
        var had_error = false;
        var first_detail: ?[]u8 = null;
        defer if (first_detail) |detail| self.allocator.free(detail);

        for (target_ids.items, 0..) |target_id, target_index| {
            const index = self.findItemIndex(target_id) orelse {
                failed += 1;
                continue;
            };
            const item = &self.items.items[index];
            var option: ?*const sandbox.backend.ApprovalOption = null;
            switch (mode) {
                .grant => {
                    const grant_count = grantOptionCount(&item.request);
                    if (grant_count == 0) {
                        failed += 1;
                        if (first_detail == null) first_detail = self.allocator.dupe(u8, "no grant option offered") catch null;
                        continue;
                    }
                    option = nthGrantOption(&item.request, item.selected_grant % grant_count);
                },
                .dismiss => {
                    option = dismissOption(&item.request);
                    if (option == null) {
                        failed += 1;
                        if (first_detail == null) first_detail = self.allocator.dupe(u8, "no dismiss option offered") catch null;
                        continue;
                    }
                },
            }
            const selected_option = option.?;
            security.input.validateApprovalId(item.request.id) catch {
                failed += 1;
                had_error = true;
                if (first_detail == null) first_detail = self.allocator.dupe(u8, "invalid approval identifier") catch null;
                continue;
            };
            security.input.validateOptionId(selected_option.id) catch {
                failed += 1;
                had_error = true;
                if (first_detail == null) first_detail = self.allocator.dupe(u8, "invalid option identifier") catch null;
                continue;
            };

            switch (backend.respondApproval(self.allocator, item.request.id, selected_option.id)) {
                .ok => {
                    _ = self.removeCheckedId(target_id);
                    _ = self.removeItemById(target_id);
                    self.responses +|= 1;
                    self.counter_updates +|= 1;
                    succeeded += 1;
                    succeeded_flags[target_index] = true;
                },
                .err => |be_val| {
                    var be = be_val;
                    defer be.deinit(self.allocator);
                    failed += 1;
                    had_error = true;
                    if (first_detail == null) {
                        const stderr = be.sanitizedStderr();
                        first_detail = if (stderr.len > 0)
                            std.fmt.allocPrint(self.allocator, "approval response failed: {s}: {s}", .{ be.summary(), stderr }) catch null
                        else
                            std.fmt.allocPrint(self.allocator, "approval response failed: {s}", .{be.summary()}) catch null;
                    }
                },
            }
        }

        if (had_error) {
            self.refreshAfterFailure(backend);
            for (target_ids.items, 0..) |id, index| {
                if (succeeded_flags[index]) _ = self.removeItemById(id);
            }
            self.pruneChecked();
        }

        const action: []const u8 = if (mode == .grant) "Approved" else "Dismissed";
        const summary = std.fmt.allocPrint(
            self.allocator,
            "{s} {d}/{d}",
            .{ action, succeeded, target_ids.items.len },
        ) catch return error.OutOfMemory;
        defer self.allocator.free(summary);

        var success_buf: [160]u8 = undefined;
        const success_raw: ?[]const u8 = if (succeeded > 0)
            std.fmt.bufPrint(&success_buf, "\u{2713} {s}", .{summary}) catch null
        else
            null;
        var error_raw: ?[]u8 = null;
        defer if (error_raw) |text| self.allocator.free(text);
        var notice_raw: ?[]u8 = null;
        defer if (notice_raw) |text| self.allocator.free(text);
        if (failed > 0) {
            const detail = first_detail orelse "failed";
            if (had_error) {
                error_raw = std.fmt.allocPrint(
                    self.allocator,
                    "{s} ({d} failed): {s}",
                    .{ summary, failed, detail },
                ) catch return error.OutOfMemory;
            } else {
                notice_raw = std.fmt.allocPrint(
                    self.allocator,
                    "{s} ({d} skipped): {s}",
                    .{ summary, failed, detail },
                ) catch return error.OutOfMemory;
            }
        }
        try self.replaceFeedback(success_raw, error_raw, notice_raw);
        return .{
            .attempted = target_ids.items.len,
            .succeeded = succeeded,
            .failed = failed,
        };
    }

    /// Prepare a `RespondPlan` for checked approvals (or the selected approval)
    /// on the UI thread, returning null when an immediate inline notice/error
    /// handled the action without needing a backend call.
    pub fn prepareRespondPlan(
        self: *ApprovalStore,
        origin: security.authz.Origin,
        mode: RespondMode,
    ) Error!?RespondPlan {
        _ = security.authz.authorize(origin, .approval_response) catch return error.ExplicitHostUserActionRequired;
        self.pruneChecked();

        var is_batch = self.checked_ids.items.len > 0;
        var plan = RespondPlan{ .mode = mode, .is_batch = is_batch };
        errdefer plan.deinit(self.allocator);

        if (is_batch) {
            for (self.items.items) |*item| {
                if (!self.isChecked(item.id())) continue;
                try self.appendTargetToPlan(&plan, item, mode);
            }
            if (plan.targets.items.len == 0) {
                is_batch = false;
                plan.is_batch = false;
            }
        }

        if (!is_batch) {
            if (self.selected >= self.items.items.len) {
                try self.setInlineNotice("no approval selected");
                return null;
            }
            const item = &self.items.items[self.selected];
            const option = switch (mode) {
                .grant => self.selectedGrantOption() orelse {
                    try self.setInlineNotice("no grant option offered");
                    return null;
                },
                .dismiss => dismissOption(&item.request) orelse {
                    try self.setInlineNotice("no dismiss option offered");
                    return null;
                },
            };
            security.input.validateApprovalId(item.request.id) catch {
                try self.setInlineError("invalid approval identifier");
                return error.InvalidApprovalId;
            };
            security.input.validateOptionId(option.id) catch {
                try self.setInlineError("invalid option identifier");
                return error.InvalidOptionId;
            };
            try self.appendValidatedTarget(&plan, item.request.id, option.id, item.request.title);
            self.clearFeedback();
            return plan;
        }

        // If every checked item was skipped locally with zero actionable backend calls,
        // execute locally without spawning a worker.
        var any_callable = false;
        for (plan.targets.items) |*t| {
            if (t.skip_reason == null and t.option_id != null) {
                any_callable = true;
                break;
            }
        }
        if (!any_callable) {
            var res = executeRespondPlanInternal(self.allocator, null, &plan, null);
            defer res.deinit(self.allocator);
            _ = try self.applyRespondResult(&res);
            plan.deinit(self.allocator);
            return null;
        }

        self.clearFeedback();
        return plan;
    }

    fn appendValidatedTarget(
        self: *ApprovalStore,
        plan: *RespondPlan,
        id: []const u8,
        option_id: []const u8,
        title: []const u8,
    ) Error!void {
        const id_copy = self.allocator.dupe(u8, id) catch return error.OutOfMemory;
        errdefer self.allocator.free(id_copy);
        const opt_copy = self.allocator.dupe(u8, option_id) catch return error.OutOfMemory;
        errdefer self.allocator.free(opt_copy);
        const title_copy = self.allocator.dupe(u8, title) catch return error.OutOfMemory;
        errdefer self.allocator.free(title_copy);
        plan.targets.append(self.allocator, .{
            .id = id_copy,
            .option_id = opt_copy,
            .title = title_copy,
        }) catch return error.OutOfMemory;
    }

    fn appendTargetToPlan(
        self: *ApprovalStore,
        plan: *RespondPlan,
        item: *const ApprovalItem,
        mode: RespondMode,
    ) Error!void {
        const id_copy = self.allocator.dupe(u8, item.request.id) catch return error.OutOfMemory;
        errdefer self.allocator.free(id_copy);
        const title_copy = self.allocator.dupe(u8, item.request.title) catch return error.OutOfMemory;
        errdefer self.allocator.free(title_copy);

        var skip_reason: ?[]const u8 = null;
        var validation_error = false;
        var opt_copy: ?[]u8 = null;
        errdefer if (opt_copy) |o| self.allocator.free(o);

        const option: ?*const sandbox.backend.ApprovalOption = switch (mode) {
            .grant => blk: {
                const grant_count = grantOptionCount(&item.request);
                if (grant_count == 0) {
                    skip_reason = "no grant option offered";
                    break :blk null;
                }
                break :blk nthGrantOption(&item.request, item.selected_grant % grant_count);
            },
            .dismiss => blk: {
                const opt = dismissOption(&item.request);
                if (opt == null) skip_reason = "no dismiss option offered";
                break :blk opt;
            },
        };
        if (option) |opt| {
            if (security.input.validateApprovalId(item.request.id)) |_| {
                if (security.input.validateOptionId(opt.id)) |_| {
                    opt_copy = self.allocator.dupe(u8, opt.id) catch return error.OutOfMemory;
                } else |_| {
                    skip_reason = "invalid option identifier";
                    validation_error = true;
                }
            } else |_| {
                skip_reason = "invalid approval identifier";
                validation_error = true;
            }
        }
        plan.targets.append(self.allocator, .{
            .id = id_copy,
            .option_id = opt_copy,
            .title = title_copy,
            .skip_reason = skip_reason,
            .validation_error = validation_error,
        }) catch return error.OutOfMemory;
    }

    /// Apply a completed `RespondResult` back onto `ApprovalStore` on the UI thread.
    /// Consumes `result.refreshed_items` when present.
    pub fn applyRespondResult(self: *ApprovalStore, result: *RespondResult) Error!BatchOutcome {
        if (result.refreshed_items) |items| {
            result.refreshed_items = null;
            self.replaceFromOwnedApprovals(items) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {},
            };
        }
        for (result.responded_ids.items) |id| {
            _ = self.removeCheckedId(id);
            _ = self.removeItemById(id);
        }
        self.pruneChecked();
        if (result.succeeded > 0) {
            self.responses +|= @intCast(result.succeeded);
            self.counter_updates +|= @intCast(result.succeeded);
        }

        const action: []const u8 = if (result.mode == .grant) "Approved" else "Dismissed";
        if (!result.is_batch) {
            if (result.succeeded > 0 and result.responded_ids.items.len > 0) {
                const summary = std.fmt.allocPrint(
                    self.allocator,
                    "\u{2713} {s} {s}",
                    .{ action, result.responded_ids.items[0] },
                ) catch return error.OutOfMemory;
                defer self.allocator.free(summary);
                try self.setSuccess(summary);
            } else if (result.first_detail) |detail| {
                if (result.had_error) {
                    try self.setInlineError(detail);
                } else {
                    try self.setInlineNotice(detail);
                }
            }
            return .{
                .attempted = result.attempted,
                .succeeded = result.succeeded,
                .failed = result.failed,
            };
        }

        const summary = std.fmt.allocPrint(
            self.allocator,
            "{s} {d}/{d}",
            .{ action, result.succeeded, result.attempted },
        ) catch return error.OutOfMemory;
        defer self.allocator.free(summary);

        var success_buf: [160]u8 = undefined;
        const success_raw: ?[]const u8 = if (result.succeeded > 0)
            std.fmt.bufPrint(&success_buf, "\u{2713} {s}", .{summary}) catch null
        else
            null;
        var error_raw: ?[]u8 = null;
        defer if (error_raw) |text| self.allocator.free(text);
        var notice_raw: ?[]u8 = null;
        defer if (notice_raw) |text| self.allocator.free(text);
        if (result.failed > 0) {
            const detail = result.first_detail orelse "failed";
            if (result.had_error) {
                error_raw = std.fmt.allocPrint(
                    self.allocator,
                    "{s} ({d} failed): {s}",
                    .{ summary, result.failed, detail },
                ) catch return error.OutOfMemory;
            } else {
                notice_raw = std.fmt.allocPrint(
                    self.allocator,
                    "{s} ({d} skipped): {s}",
                    .{ summary, result.failed, detail },
                ) catch return error.OutOfMemory;
            }
        }
        try self.replaceFeedback(success_raw, error_raw, notice_raw);
        return .{
            .attempted = result.attempted,
            .succeeded = result.succeeded,
            .failed = result.failed,
        };
    }

    /// Update a status bar state's open-approval counter from this store.
    pub fn applyToStatusBar(self: *const ApprovalStore, state: *tui.status_bar.StatusBarState) void {
        const clamped: u32 = @intCast(@min(self.items.items.len, std.math.maxInt(u32)));
        state.open_approvals = clamped;
    }

    /// Update OSC 2 counters from this store (`unread_count` supplied by caller).
    pub fn applyToOsc2(self: *const ApprovalStore, osc2: *tui.osc2.Osc2Controller, unread_count: u32) void {
        const open: u64 = @intCast(self.items.items.len);
        osc2.setCounters(open, unread_count);
    }
};

fn readFixture(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
}

fn expectSafe(text: []const u8) !void {
    try std.testing.expect(std.unicode.utf8ValidateSlice(text));
    try std.testing.expect(std.mem.indexOfScalar(u8, text, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, text, 0x07) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, text, '\n') == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, text, '\r') == null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\u{202E}") == null);
}

test "NET-APR-001.I1 loads approvals filtered strictly to active sandbox" {
    // @test(NET-APR-001.I1#e781e5c2)
    const allocator = std.testing.allocator;
    const json = try readFixture(allocator, "testdata/sbx/json/approval_ls.json");
    defer allocator.free(json);

    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    const sx = fake.asBackend();

    var demo = try ApprovalStore.init(allocator, "claude-demo");
    defer demo.deinit();
    try demo.loadFromBackend(sx);
    try std.testing.expectEqual(@as(usize, 1), demo.count());
    try std.testing.expectEqualStrings("apr-123", demo.itemAt(0).?.id());
    try std.testing.expectEqualStrings("claude-demo", demo.itemAt(0).?.sandboxName().?);
    try std.testing.expectEqual(@as(usize, 1), fake.approval_list_calls);

    var other = try ApprovalStore.init(allocator, "opencode-api-dev");
    defer other.deinit();
    try other.loadFromBackend(sx);
    try std.testing.expectEqual(@as(usize, 1), other.count());
    try std.testing.expectEqualStrings("apr-456", other.itemAt(0).?.id());

    var none = try ApprovalStore.init(allocator, "no-such-sandbox");
    defer none.deinit();
    try none.loadFromBackend(sx);
    try std.testing.expectEqual(@as(usize, 0), none.count());

    // Syncing owned approvals (as from EventWorker.cloneApprovals) also filters strictly.
    const parsed = try sandbox.json_parsers.parseApprovalLs(allocator, json);
    var sync_store = try ApprovalStore.init(allocator, "claude-demo");
    defer sync_store.deinit();
    try sync_store.replaceFromOwnedApprovals(parsed);
    try std.testing.expectEqual(@as(usize, 1), sync_store.count());
    try std.testing.expectEqualStrings("apr-123", sync_store.itemAt(0).?.id());
}

test "NET-APR-001.I1 syncs approvals from EventWorker.cloneApprovals without leaks" {
    // @test(NET-APR-001.I1#e781e5c2)
    const allocator = std.testing.allocator;
    const approvals_json =
        "[{\"id\":\"apr-sync\",\"title\":\"Synced\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = approvals_json,
        .events_json = "",
    });
    const worker = try sandbox.events.EventWorker.start(allocator, fake.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 20,
        .max_backoff_ms = 80,
    });
    defer worker.deinit();

    var ready = false;
    for (0..300) |_| {
        if (worker.summary().open_approvals == 1) {
            ready = true;
            break;
        }
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(10), .awake) catch {};
    }
    try std.testing.expect(ready);

    var store = try ApprovalStore.init(allocator, "claude-demo");
    defer store.deinit();
    try store.syncFromEventWorker(worker);
    try std.testing.expectEqual(@as(usize, 1), store.count());
    try std.testing.expectEqualStrings("apr-sync", store.itemAt(0).?.id());
    worker.stopAndJoin();
    try std.testing.expectEqual(@as(usize, 0), fake.process_launches);
}

fn expectOptionClassification(id: []const u8, label: []const u8, expected_dismiss: bool) !void {
    const allocator = std.testing.allocator;
    const owned_id = try allocator.dupe(u8, id);
    defer allocator.free(owned_id);
    const owned_label = try allocator.dupe(u8, label);
    defer allocator.free(owned_label);
    var option = sandbox.backend.ApprovalOption{ .id = owned_id, .label = owned_label };
    try std.testing.expectEqual(expected_dismiss, isDismissOption(&option));
}

test "NET-APR-001.I2 token classifier prevents grant/dismiss substring inversion" {
    // @test(NET-APR-001.I2#0a683dc0)
    // Explicit grant or negation tokens always classify as grant.
    try expectOptionClassification("allow_non_dismiss", "Allow (do not dismiss)", false);
    try expectOptionClassification("override_deny", "Override deny rule", false);
    try expectOptionClassification("opt-permit", "Permit once", false);
    try expectOptionClassification("opt-accept", "Accept", false);
    try expectOptionClassification("opt-grant", "Grant", false);
    try expectOptionClassification("opt-approve", "Approve", false);
    try expectOptionClassification("opt-not-dismiss", "Do not dismiss", false);
    try expectOptionClassification("opt-no-deny", "No deny", false);
    try expectOptionClassification("allow", "Dismiss", false);
    try expectOptionClassification("opt-dismiss", "Allow", false);
    try expectOptionClassification("opt-non", "Dismiss", false);

    // Exact dismiss tokens classify as dismiss (ASCII case-insensitive).
    try expectOptionClassification("opt-dismiss", "Dismiss", true);
    try expectOptionClassification("opt-deny", "Deny", true);
    try expectOptionClassification("opt-reject", "Reject", true);
    try expectOptionClassification("opt-decline", "Decline", true);
    try expectOptionClassification("opt-cancel", "Cancel", true);
    try expectOptionClassification("OPT-DISMISS", "DISMISS", true);

    // Raw substrings inside longer tokens do not trigger dismiss classification.
    try expectOptionClassification("opt-rejected", "Rejected", false);
    try expectOptionClassification("opt-cancellation", "Cancellation", false);
    try expectOptionClassification("opt-denial", "Denial", false);
}

test "NET-APR-001.I2 grant-like non-dismiss options refuse x without backend call" {
    // @test(NET-APR-001.I2#0a683dc0)
    // @test(NET-APR-001.I3#c1d58a35)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"apr-non\",\"title\":\"Non dismiss\",\"sandbox_name\":\"s\",\"options\":[" ++
        "{\"id\":\"allow_non_dismiss\",\"label\":\"Allow (do not dismiss)\"}," ++
        "{\"id\":\"override_deny\",\"label\":\"Override deny rule\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    var store = try ApprovalStore.init(allocator, "s");
    defer store.deinit();
    try store.loadFromBackend(fake.asBackend());

    const req = &store.itemAt(0).?.request;
    try std.testing.expectEqual(@as(usize, 2), grantOptionCount(req));
    try std.testing.expect(dismissOption(req) == null);
    const outcome = try store.dismissSelected(fake.asBackend(), .host_user_key);
    try std.testing.expectEqual(ActionOutcome.inline_notice, outcome);
    try std.testing.expectEqual(@as(usize, 0), fake.approval_responses);
    try std.testing.expectEqual(@as(usize, 1), store.count());
    try std.testing.expect(store.notice() != null);
    try std.testing.expect(std.mem.indexOf(u8, store.notice().?, "dismiss") != null);
}

test "NET-APR-001.I2 dismiss-only cancel/decline/reject/deny options refuse y without backend call" {
    // @test(NET-APR-001.I2#0a683dc0)
    // @test(NET-APR-001.I3#c1d58a35)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"apr-dismiss-only\",\"title\":\"Dismiss only\",\"sandbox_name\":\"s\",\"options\":[" ++
        "{\"id\":\"opt-cancel\",\"label\":\"Cancel\"}," ++
        "{\"id\":\"opt-decline\",\"label\":\"Decline\"}," ++
        "{\"id\":\"opt-reject\",\"label\":\"Reject\"}," ++
        "{\"id\":\"opt-deny\",\"label\":\"Deny\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    var store = try ApprovalStore.init(allocator, "s");
    defer store.deinit();
    try store.loadFromBackend(fake.asBackend());

    const req = &store.itemAt(0).?.request;
    try std.testing.expectEqual(@as(usize, 0), grantOptionCount(req));
    try std.testing.expectEqualStrings("opt-cancel", dismissOption(req).?.id);
    const outcome = try store.approveSelected(fake.asBackend(), .host_user_key);
    try std.testing.expectEqual(ActionOutcome.inline_notice, outcome);
    try std.testing.expectEqual(@as(usize, 0), fake.approval_responses);
    try std.testing.expectEqual(@as(usize, 1), store.count());
    try std.testing.expect(store.notice() != null);
    try std.testing.expect(std.mem.indexOf(u8, store.notice().?, "grant") != null);
}

test "NET-APR-001.I2 reads option ids and labels exclusively from JSON fixtures" {
    // @test(NET-APR-001.I2#0a683dc0)
    const allocator = std.testing.allocator;

    const real_json = try readFixture(allocator, "testdata/sbx/json/real_v054_approval_ls.json");
    defer allocator.free(real_json);
    var real_fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = real_json });
    var real_store = try ApprovalStore.init(allocator, "claude-capsilo");
    defer real_store.deinit();
    try real_store.loadFromBackend(real_fake.asBackend());
    try std.testing.expectEqual(@as(usize, 2), real_store.count());
    const first = real_store.itemAt(0).?;
    try std.testing.expectEqualStrings("raw.githubusercontent.com:443", first.title());
    try std.testing.expectEqual(@as(usize, 2), first.request.options.len);
    try std.testing.expectEqualStrings("allow", first.request.options[0].id);
    try std.testing.expectEqualStrings("Allow", first.request.options[0].label);
    try std.testing.expectEqualStrings("dismiss", first.request.options[1].id);
    try std.testing.expectEqualStrings("Dismiss", first.request.options[1].label);
    try std.testing.expectEqual(@as(usize, 1), grantOptionCount(&first.request));
    try std.testing.expectEqualStrings("allow", nthGrantOption(&first.request, 0).?.id);
    try std.testing.expectEqualStrings("dismiss", dismissOption(&first.request).?.id);

    const multi_json = try readFixture(allocator, "testdata/sbx/json/approval_ls.json");
    defer allocator.free(multi_json);
    var multi_fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = multi_json });
    var multi_store = try ApprovalStore.init(allocator, "claude-demo");
    defer multi_store.deinit();
    try multi_store.loadFromBackend(multi_fake.asBackend());
    try std.testing.expectEqual(@as(usize, 1), multi_store.count());
    const multi = multi_store.itemAt(0).?;
    try std.testing.expectEqualStrings("apr-123", multi.id());
    try std.testing.expectEqual(@as(usize, 3), multi.request.options.len);
    try std.testing.expectEqualStrings("opt-allow-once", multi.request.options[0].id);
    try std.testing.expectEqualStrings("Allow once", multi.request.options[0].label);
    try std.testing.expectEqualStrings("opt-allow-persist", multi.request.options[1].id);
    try std.testing.expectEqualStrings("Allow for this sandbox", multi.request.options[1].label);
    try std.testing.expectEqualStrings("opt-dismiss", multi.request.options[2].id);
    try std.testing.expectEqualStrings("Dismiss", multi.request.options[2].label);
    try std.testing.expectEqual(@as(usize, 2), grantOptionCount(&multi.request));
    try std.testing.expectEqualStrings("opt-dismiss", dismissOption(&multi.request).?.id);

    var opencode = try ApprovalStore.init(allocator, "opencode-api-dev");
    defer opencode.deinit();
    try opencode.loadFromBackend(multi_fake.asBackend());
    const single = opencode.itemAt(0).?;
    try std.testing.expectEqualStrings("apr-456", single.id());
    try std.testing.expectEqualStrings("opt-approve", single.request.options[0].id);
    try std.testing.expectEqual(@as(usize, 1), grantOptionCount(&single.request));
    try std.testing.expect(dismissOption(&single.request) == null);
}

test "NET-APR-001.I3 cycles grant options and shows sanitized inline notices without backend calls" {
    // @test(NET-APR-001.I3#c1d58a35)
    const allocator = std.testing.allocator;
    const multi_json = try readFixture(allocator, "testdata/sbx/json/approval_ls.json");
    defer allocator.free(multi_json);

    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = multi_json });
    var store = try ApprovalStore.init(allocator, "claude-demo");
    defer store.deinit();
    try store.loadFromBackend(fake.asBackend());

    try std.testing.expectEqualStrings("opt-allow-once", store.selectedGrantOption().?.id);
    store.cycleGrantNext();
    try std.testing.expectEqualStrings("opt-allow-persist", store.selectedGrantOption().?.id);
    store.cycleGrantNext();
    try std.testing.expectEqualStrings("opt-allow-once", store.selectedGrantOption().?.id);
    store.cycleGrantPrev();
    try std.testing.expectEqualStrings("opt-allow-persist", store.selectedGrantOption().?.id);

    // Missing dismiss option (apr-456 offers only a grant) -> notice, zero backend calls.
    var single_store = try ApprovalStore.init(allocator, "opencode-api-dev");
    defer single_store.deinit();
    try single_store.loadFromBackend(fake.asBackend());
    const outcome = try single_store.dismissSelected(fake.asBackend(), .host_user_key);
    try std.testing.expectEqual(ActionOutcome.inline_notice, outcome);
    try std.testing.expectEqual(@as(usize, 0), fake.approval_responses);
    try std.testing.expectEqual(@as(usize, 1), single_store.count());
    try std.testing.expect(single_store.notice() != null);
    try expectSafe(single_store.notice().?);
    try std.testing.expect(std.mem.indexOf(u8, single_store.notice().?, "dismiss") != null);

    const deny_only_json =
        "[{\"id\":\"apr-deny\",\"title\":\"Only deny\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"opt-deny\",\"label\":\"Deny\"}]}]";
    var deny_fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = deny_only_json });
    var deny_store = try ApprovalStore.init(allocator, "s");
    defer deny_store.deinit();
    try deny_store.loadFromBackend(deny_fake.asBackend());
    try std.testing.expectEqual(@as(usize, 0), grantOptionCount(&deny_store.itemAt(0).?.request));
    const grant_outcome = try deny_store.approveSelected(deny_fake.asBackend(), .host_user_key);
    try std.testing.expectEqual(ActionOutcome.inline_notice, grant_outcome);
    try std.testing.expectEqual(@as(usize, 0), deny_fake.approval_responses);
    try std.testing.expect(std.mem.indexOf(u8, deny_store.notice().?, "grant") != null);
    try expectSafe(deny_store.notice().?);

    // No options at all: both y and x show notices with zero backend calls.
    const empty_opts_json = "[{\"id\":\"apr-empty\",\"title\":\"No options\",\"sandbox_name\":\"s\",\"options\":[]}]";
    var empty_fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = empty_opts_json });
    var empty_store = try ApprovalStore.init(allocator, "s");
    defer empty_store.deinit();
    try empty_store.loadFromBackend(empty_fake.asBackend());
    try std.testing.expectEqual(ActionOutcome.inline_notice, try empty_store.approveSelected(empty_fake.asBackend(), .host_user_key));
    try std.testing.expectEqual(ActionOutcome.inline_notice, try empty_store.dismissSelected(empty_fake.asBackend(), .host_user_key));
    try std.testing.expectEqual(@as(usize, 0), empty_fake.approval_responses);
}

test "NET-APR-001.I4 approve and reject invoke respondApproval with exact ids and host-user auth" {
    // @test(NET-APR-001.I4#ff40903b)
    const allocator = std.testing.allocator;
    const json = try readFixture(allocator, "testdata/sbx/json/approval_ls.json");
    defer allocator.free(json);

    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    var store = try ApprovalStore.init(allocator, "claude-demo");
    defer store.deinit();
    try store.loadFromBackend(fake.asBackend());

    const outcome = try store.approveSelected(fake.asBackend(), .host_user_key);
    try std.testing.expectEqual(ActionOutcome.responded, outcome);
    try std.testing.expectEqual(@as(usize, 1), fake.approval_responses);
    try std.testing.expectEqualStrings("apr-123", fake.lastApprovalId());
    try std.testing.expectEqualStrings("opt-allow-once", fake.lastOptionId());
    try std.testing.expectEqual(@as(usize, 0), fake.process_launches);
    try std.testing.expectEqual(@as(usize, 0), store.count());

    // Non-host origins never call the backend and leave the approval untouched.
    const origins = [_]security.authz.Origin{ .daemon_event, .agent_pty_output, .automatic_timer };
    for (origins) |origin| {
        var fake2 = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
        var store2 = try ApprovalStore.init(allocator, "claude-demo");
        defer store2.deinit();
        try store2.loadFromBackend(fake2.asBackend());
        try std.testing.expectError(error.ExplicitHostUserActionRequired, store2.approveSelected(fake2.asBackend(), origin));
        try std.testing.expectError(error.ExplicitHostUserActionRequired, store2.dismissSelected(fake2.asBackend(), origin));
        try std.testing.expectEqual(@as(usize, 0), fake2.approval_responses);
        try std.testing.expectEqual(@as(usize, 1), store2.count());
    }
}

test "NET-APR-001.I5 success removes answered approval and reports counter updates" {
    // @test(NET-APR-001.I5#48c99ef5)
    const allocator = std.testing.allocator;
    const json = try readFixture(allocator, "testdata/sbx/json/real_v054_approval_ls.json");
    defer allocator.free(json);

    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    var store = try ApprovalStore.init(allocator, "claude-capsilo");
    defer store.deinit();
    try store.loadFromBackend(fake.asBackend());
    try std.testing.expectEqual(@as(usize, 2), store.count());
    try std.testing.expectEqual(@as(u64, 0), store.counterUpdates());

    const answered_id = store.itemAt(0).?.id();
    try std.testing.expectEqual(ActionOutcome.responded, try store.approveSelected(fake.asBackend(), .host_user_key));
    try std.testing.expectEqual(@as(usize, 1), store.count());
    try std.testing.expectEqual(@as(u64, 1), store.counterUpdates());
    try std.testing.expect(store.consumeCounterUpdate());
    try std.testing.expect(!store.consumeCounterUpdate());
    try std.testing.expectEqualStrings("network:rxrNcKnOG64KgoHniARfGhQlKy1yIxtqfTk8X0YSdFw", store.itemAt(0).?.id());
    try std.testing.expect(!std.mem.eql(u8, answered_id, store.itemAt(0).?.id()));

    var status = tui.status_bar.StatusBarState{};
    store.applyToStatusBar(&status);
    try std.testing.expectEqual(@as(u32, 1), status.open_approvals);
}

test "NET-APR-001.I5 removing index 0 preserves remaining approval selected grant index" {
    // @test(NET-APR-001.I5#48c99ef5)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"a0\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[" ++
        "{\"id\":\"a0-allow-1\",\"label\":\"Allow once\"}," ++
        "{\"id\":\"a0-allow-2\",\"label\":\"Allow persist\"}," ++
        "{\"id\":\"a0-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"a1\",\"title\":\"Second\",\"sandbox_name\":\"s\",\"options\":[" ++
        "{\"id\":\"a1-allow-1\",\"label\":\"Allow once\"}," ++
        "{\"id\":\"a1-allow-2\",\"label\":\"Allow persist\"}," ++
        "{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    var store = try ApprovalStore.init(allocator, "s");
    defer store.deinit();
    try store.loadFromBackend(fake.asBackend());

    store.moveDown();
    try std.testing.expectEqual(@as(usize, 1), store.selectedIndex());
    try std.testing.expectEqualStrings("a1-allow-1", store.selectedGrantOption().?.id);
    store.cycleGrantNext();
    try std.testing.expectEqualStrings("a1-allow-2", store.selectedGrantOption().?.id);
    try std.testing.expectEqual(@as(usize, 1), store.itemAt(1).?.selected_grant);

    store.moveUp();
    try std.testing.expectEqual(@as(usize, 0), store.selectedIndex());
    try std.testing.expectEqual(ActionOutcome.responded, try store.approveSelected(fake.asBackend(), .host_user_key));
    try std.testing.expectEqual(@as(usize, 1), store.count());
    try std.testing.expectEqualStrings("a1", store.itemAt(0).?.id());
    try std.testing.expectEqual(@as(usize, 1), store.itemAt(0).?.selected_grant);
    try std.testing.expectEqualStrings("a1-allow-2", store.selectedGrantOption().?.id);

    // The preserved index is also used for the next response.
    try std.testing.expectEqual(ActionOutcome.responded, try store.approveSelected(fake.asBackend(), .host_user_key));
    try std.testing.expectEqualStrings("a1-allow-2", fake.lastOptionId());
}

test "NET-APR-001.I6 rejects malformed and flag-injecting approval/option ids before backend call" {
    // @test(NET-APR-001.I6#76784fe6)
    const allocator = std.testing.allocator;

    const bad_approval_json =
        "[{\"id\":\"--approve\",\"title\":\"bad id\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"}]}]";
    var fake_a = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = bad_approval_json });
    var store_a = try ApprovalStore.init(allocator, "s");
    defer store_a.deinit();
    try store_a.loadFromBackend(fake_a.asBackend());
    try std.testing.expectError(error.InvalidApprovalId, store_a.approveSelected(fake_a.asBackend(), .host_user_key));
    try std.testing.expectEqual(@as(usize, 0), fake_a.approval_responses);
    try std.testing.expect(store_a.inlineError() != null);
    try expectSafe(store_a.inlineError().?);

    const bad_option_json =
        "[{\"id\":\"apr-1\",\"title\":\"bad option\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"bad option\",\"label\":\"Allow\"}]}]";
    var fake_b = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = bad_option_json });
    var store_b = try ApprovalStore.init(allocator, "s");
    defer store_b.deinit();
    try store_b.loadFromBackend(fake_b.asBackend());
    try std.testing.expectError(error.InvalidOptionId, store_b.approveSelected(fake_b.asBackend(), .host_user_key));
    try std.testing.expectEqual(@as(usize, 0), fake_b.approval_responses);
    try std.testing.expect(store_b.inlineError() != null);
    try expectSafe(store_b.inlineError().?);

    const c1_approval_json =
        "[{\"id\":\"apr\\u00801\",\"title\":\"c1\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"}]}]";
    var fake_c = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = c1_approval_json });
    var store_c = try ApprovalStore.init(allocator, "s");
    defer store_c.deinit();
    try store_c.loadFromBackend(fake_c.asBackend());
    try std.testing.expectError(error.InvalidApprovalId, store_c.approveSelected(fake_c.asBackend(), .host_user_key));
    try std.testing.expectEqual(@as(usize, 0), fake_c.approval_responses);
}

test "NET-APR-001.S1 approve apr-123 with default allow option removes it" {
    // @test(NET-APR-001.S1#9556c723)
    const allocator = std.testing.allocator;
    const json = try readFixture(allocator, "testdata/sbx/json/approval_ls.json");
    defer allocator.free(json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    var store = try ApprovalStore.init(allocator, "claude-demo");
    defer store.deinit();
    try store.loadFromBackend(fake.asBackend());
    try std.testing.expectEqualStrings("apr-123", store.itemAt(0).?.id());

    try std.testing.expectEqual(ActionOutcome.responded, try store.approveSelected(fake.asBackend(), .host_user_key));
    try std.testing.expectEqual(@as(usize, 1), fake.approval_responses);
    try std.testing.expectEqualStrings("apr-123", fake.lastApprovalId());
    try std.testing.expectEqualStrings("opt-allow-once", fake.lastOptionId());
    try std.testing.expectEqual(@as(usize, 0), store.count());
}

test "NET-APR-001.S2 dismiss apr-123 with dismiss option updates counters" {
    // @test(NET-APR-001.S2#80da7470)
    const allocator = std.testing.allocator;
    const json = try readFixture(allocator, "testdata/sbx/json/approval_ls.json");
    defer allocator.free(json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    var store = try ApprovalStore.init(allocator, "claude-demo");
    defer store.deinit();
    try store.loadFromBackend(fake.asBackend());

    try std.testing.expectEqual(ActionOutcome.responded, try store.dismissSelected(fake.asBackend(), .host_user_key));
    try std.testing.expectEqual(@as(usize, 1), fake.approval_responses);
    try std.testing.expectEqualStrings("apr-123", fake.lastApprovalId());
    try std.testing.expectEqualStrings("opt-dismiss", fake.lastOptionId());
    try std.testing.expectEqual(@as(usize, 0), store.count());
    try std.testing.expectEqual(@as(u64, 1), store.counterUpdates());
}

const FlakyRespondBackend = struct {
    fake: *sandbox.fake_backend.FakeSbxBackend,
    list_calls: usize = 0,
    respond_calls: usize = 0,
    next_approvals_json: ?[]const u8 = null,
    fail_list_call: ?usize = null,
    only_fail_id: ?[]const u8 = null,

    fn asBackend(self: *FlakyRespondBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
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
    fn listApprovals(ctx: *anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.ApprovalRequest) {
        const self: *FlakyRespondBackend = @ptrCast(@alignCast(ctx));
        self.list_calls += 1;
        if (self.fail_list_call) |target| {
            if (self.list_calls == target) return .{ .err = .{ .kind = .io_failed } };
        }
        return self.fake.asBackend().listApprovals(allocator);
    }
    fn respondApproval(ctx: *anyopaque, allocator: std.mem.Allocator, id: []const u8, option_id: []const u8) sandbox.backend.Outcome(void) {
        const self: *FlakyRespondBackend = @ptrCast(@alignCast(ctx));
        self.respond_calls += 1;
        if (self.next_approvals_json) |json| self.fake.fixtures.approvals_json = json;
        if (self.only_fail_id) |fail_id| {
            if (!std.mem.eql(u8, id, fail_id)) {
                return self.fake.asBackend().respondApproval(allocator, id, option_id);
            }
        }
        const stderr = allocator.dupe(u8, "\x1b[31mexpired\x1b[0m\r\n") catch return .{ .err = .{ .kind = .io_failed } };
        return .{ .err = .{ .kind = .non_zero_exit, .stderr = stderr } };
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
    };
};

test "NET-APR-001.E1 backend failure records sanitized error and refreshes approval list" {
    // @test(NET-APR-001.E1#de6b5000)
    const allocator = std.testing.allocator;
    const old_json =
        "[{\"id\":\"apr-old\",\"title\":\"Old\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}]";
    const new_json =
        "[{\"id\":\"apr-new\",\"title\":\"New\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = old_json });
    var flaky = FlakyRespondBackend{ .fake = &fake, .next_approvals_json = new_json };
    const sx = flaky.asBackend();

    var store = try ApprovalStore.init(allocator, "s");
    defer store.deinit();
    try store.loadFromBackend(sx);
    try std.testing.expectEqual(@as(usize, 1), flaky.list_calls);
    try std.testing.expectEqualStrings("apr-old", store.itemAt(0).?.id());

    const outcome = try store.approveSelected(sx, .host_user_key);
    try std.testing.expectEqual(ActionOutcome.backend_error, outcome);
    try std.testing.expectEqual(@as(usize, 1), flaky.respond_calls);
    try std.testing.expectEqual(@as(usize, 2), flaky.list_calls);
    try std.testing.expect(store.inlineError() != null);
    try expectSafe(store.inlineError().?);
    try std.testing.expect(std.mem.indexOf(u8, store.inlineError().?, "expired") != null);
    try std.testing.expect(std.mem.indexOf(u8, store.inlineError().?, "approval response failed") != null);
    try std.testing.expectEqual(@as(usize, 1), store.count());
    try std.testing.expectEqualStrings("apr-new", store.itemAt(0).?.id());
    try std.testing.expectEqual(@as(u64, 0), store.counterUpdates());
}

test "NET-APR-001.I1 loadFromBackend passes checkAllAllocationFailures without leaks" {
    // @test(NET-APR-001.I1#e781e5c2)
    const json =
        "[{\"id\":\"apr-1\",\"title\":\"Allow net\",\"detail\":\"d\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}]";
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
            var store = try ApprovalStore.init(allocator, "s");
            defer store.deinit();
            try store.loadFromBackend(fake.asBackend());
            std.testing.expectEqual(@as(usize, 1), store.count()) catch return error.TestUnexpectedResult;
            _ = try store.approveSelected(fake.asBackend(), .host_user_key);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "NET-APR-001.E1 backend failure refresh paths pass checkAllAllocationFailures" {
    // @test(NET-APR-001.E1#de6b5000)
    const Impl = struct {
        const old_json =
            "[{\"id\":\"apr-old\",\"title\":\"Old\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}]";
        const new_json =
            "[{\"id\":\"apr-new\",\"title\":\"New\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}]";

        fn runRefreshSuccess(allocator: std.mem.Allocator) !void {
            var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = old_json });
            var flaky = FlakyRespondBackend{ .fake = &fake, .next_approvals_json = new_json };
            const sx = flaky.asBackend();
            var store = try ApprovalStore.init(allocator, "s");
            defer store.deinit();
            try store.loadFromBackend(sx);
            const outcome = try store.approveSelected(sx, .host_user_key);
            if (outcome != .backend_error) return error.TestUnexpectedResult;
            if (store.inlineError() == null) return error.TestUnexpectedResult;
            if (store.count() != 1) return error.TestUnexpectedResult;
            // A swallowed allocation failure during refresh leaves the old list
            // intact; surface it as OOM so checkAllAllocationFailures leak-checks it.
            if (!std.mem.eql(u8, store.itemAt(0).?.id(), "apr-new")) return error.OutOfMemory;
        }

        fn runRefreshFailure(allocator: std.mem.Allocator) !void {
            var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = old_json });
            var flaky = FlakyRespondBackend{ .fake = &fake, .fail_list_call = 2 };
            const sx = flaky.asBackend();
            var store = try ApprovalStore.init(allocator, "s");
            defer store.deinit();
            try store.loadFromBackend(sx);
            const outcome = try store.approveSelected(sx, .host_user_key);
            if (outcome != .backend_error) return error.TestUnexpectedResult;
            if (store.inlineError() == null) return error.TestUnexpectedResult;
            if (store.count() != 1) return error.TestUnexpectedResult;
            if (!std.mem.eql(u8, store.itemAt(0).?.id(), "apr-old")) return error.TestUnexpectedResult;
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.runRefreshSuccess, .{});
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.runRefreshFailure, .{});
}

const three_approvals_json =
    "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}," ++
    "{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a2-allow\",\"label\":\"Allow\"},{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}," ++
    "{\"id\":\"apr-3\",\"title\":\"Third\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a3-allow-1\",\"label\":\"Allow once\"},{\"id\":\"a3-allow-2\",\"label\":\"Allow persist\"},{\"id\":\"a3-dismiss\",\"label\":\"Dismiss\"}]}]";

test "NET-APR-001.I3 I4 checklist toggle, select-all and prune on refresh" {
    // @test(NET-APR-001.I3#c1d58a35)
    // @test(NET-APR-001.I4#ff40903b)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = three_approvals_json });
    var store = try ApprovalStore.init(allocator, "s");
    defer store.deinit();
    try store.loadFromBackend(fake.asBackend());
    try std.testing.expectEqual(@as(usize, 3), store.count());
    try std.testing.expectEqual(@as(usize, 0), store.checkedCount());

    try store.toggleCheckedSelected();
    try std.testing.expect(store.isChecked("apr-1"));
    try std.testing.expectEqual(@as(usize, 1), store.checkedCount());
    try store.toggleCheckedSelected();
    try std.testing.expect(!store.isChecked("apr-1"));
    try std.testing.expectEqual(@as(usize, 0), store.checkedCount());

    try store.toggleCheckAll();
    try std.testing.expectEqual(@as(usize, 3), store.checkedCount());
    try std.testing.expect(store.isChecked("apr-1"));
    try std.testing.expect(store.isChecked("apr-2"));
    try std.testing.expect(store.isChecked("apr-3"));
    try store.toggleCheckAll();
    try std.testing.expectEqual(@as(usize, 0), store.checkedCount());

    store.moveDown();
    try store.toggleCheckedSelected();
    try std.testing.expect(store.isChecked("apr-2"));
    try store.toggleCheckAll();
    try std.testing.expectEqual(@as(usize, 3), store.checkedCount());

    // Refresh/resync pruning drops marks for approvals that vanished.
    const shrunk = "[{\"id\":\"apr-3\",\"title\":\"Third\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a3-allow-1\",\"label\":\"Allow once\"},{\"id\":\"a3-dismiss\",\"label\":\"Dismiss\"}]}]";
    fake.fixtures.approvals_json = shrunk;
    try store.loadFromBackend(fake.asBackend());
    try std.testing.expectEqual(@as(usize, 1), store.count());
    try std.testing.expectEqual(@as(usize, 1), store.checkedCount());
    try std.testing.expect(store.isChecked("apr-3"));
    try std.testing.expect(!store.isChecked("apr-1"));
    try std.testing.expect(!store.isChecked("apr-2"));

    const only_first_json =
        "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}]";
    const parsed = try sandbox.json_parsers.parseApprovalLs(allocator, only_first_json);
    try store.replaceFromOwnedApprovals(parsed);
    try std.testing.expectEqual(@as(usize, 1), store.count());
    try std.testing.expectEqual(@as(usize, 0), store.checkedCount());
}

test "NET-APR-001.S3 batch approves checked approvals individually and leaves unchecked open" {
    // @test(NET-APR-001.S3#9520b95c)
    // @test(NET-APR-001.I3#c1d58a35)
    // @test(NET-APR-001.I4#ff40903b)
    // @test(NET-APR-001.I5#48c99ef5)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = three_approvals_json });
    var store = try ApprovalStore.init(allocator, "s");
    defer store.deinit();
    try store.loadFromBackend(fake.asBackend());

    try store.toggleCheckedSelected(); // apr-1
    store.moveDown();
    store.moveDown();
    try std.testing.expectEqualStrings("apr-3", store.selectedItem().?.id());
    store.cycleGrantNext();
    try store.toggleCheckedSelected(); // apr-3 with grant index 1
    try std.testing.expectEqual(@as(usize, 2), store.checkedCount());

    const outcome = try store.approveBatch(fake.asBackend(), .host_user_key);
    try std.testing.expectEqual(@as(usize, 2), outcome.attempted);
    try std.testing.expectEqual(@as(usize, 2), outcome.succeeded);
    try std.testing.expectEqual(@as(usize, 0), outcome.failed);
    try std.testing.expectEqual(@as(usize, 2), fake.approval_responses);
    try std.testing.expectEqualStrings("apr-3", fake.lastApprovalId());
    try std.testing.expectEqualStrings("a3-allow-2", fake.lastOptionId());
    try std.testing.expectEqual(@as(usize, 1), store.count());
    try std.testing.expectEqualStrings("apr-2", store.selectedItem().?.id());
    try std.testing.expectEqual(@as(usize, 0), store.checkedCount());
    try std.testing.expectEqualStrings("\u{2713} Approved 2/2", store.success().?);
    try std.testing.expectEqual(@as(u64, 2), store.responseCount());
    try std.testing.expectEqual(@as(u64, 2), store.counterUpdates());
}

test "NET-APR-001.I3 batch dismiss preserves failed checked item and reports partial counts" {
    // @test(NET-APR-001.I3#c1d58a35)
    // @test(NET-APR-001.E1#de6b5000)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = three_approvals_json });
    var flaky = FlakyRespondBackend{ .fake = &fake, .only_fail_id = "apr-2" };
    const sx = flaky.asBackend();
    var store = try ApprovalStore.init(allocator, "s");
    defer store.deinit();
    try store.loadFromBackend(sx);
    try store.toggleCheckAll();

    const outcome = try store.dismissBatch(sx, .host_user_key);
    try std.testing.expectEqual(@as(usize, 3), outcome.attempted);
    try std.testing.expectEqual(@as(usize, 2), outcome.succeeded);
    try std.testing.expectEqual(@as(usize, 1), outcome.failed);
    try std.testing.expectEqual(@as(usize, 3), flaky.respond_calls);
    try std.testing.expectEqual(@as(usize, 2), flaky.list_calls); // initial load + failure refresh
    try std.testing.expectEqual(@as(usize, 1), store.count());
    try std.testing.expectEqualStrings("apr-2", store.itemAt(0).?.id());
    try std.testing.expectEqual(@as(usize, 1), store.checkedCount());
    try std.testing.expect(store.isChecked("apr-2"));
    try std.testing.expectEqualStrings("\u{2713} Dismissed 2/3", store.success().?);
    const err_text = store.inlineError() orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, err_text, "Dismissed 2/3 (1 failed)") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "expired") != null);
    try expectSafe(err_text);
}

test "NET-APR-001.I3 batch skips checked approval with no offered option without backend call" {
    // @test(NET-APR-001.I3#c1d58a35)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"apr-no-dismiss\",\"title\":\"Grant only\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"}]}," ++
        "{\"id\":\"apr-dismissable\",\"title\":\"Dismissable\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    var store = try ApprovalStore.init(allocator, "s");
    defer store.deinit();
    try store.loadFromBackend(fake.asBackend());
    try store.toggleCheckAll();

    const outcome = try store.dismissBatch(fake.asBackend(), .host_user_key);
    try std.testing.expectEqual(@as(usize, 2), outcome.attempted);
    try std.testing.expectEqual(@as(usize, 1), outcome.succeeded);
    try std.testing.expectEqual(@as(usize, 1), outcome.failed);
    try std.testing.expectEqual(@as(usize, 1), fake.approval_responses);
    try std.testing.expectEqualStrings("apr-dismissable", fake.lastApprovalId());
    try std.testing.expectEqualStrings("opt-dismiss", fake.lastOptionId());
    try std.testing.expectEqual(@as(usize, 1), store.count());
    try std.testing.expectEqualStrings("apr-no-dismiss", store.itemAt(0).?.id());
    try std.testing.expect(store.isChecked("apr-no-dismiss"));
    try std.testing.expectEqualStrings("\u{2713} Dismissed 1/2", store.success().?);
    try std.testing.expect(store.notice() != null);
    try std.testing.expect(std.mem.indexOf(u8, store.notice().?, "no dismiss option offered") != null);
}

test "NET-APR-001.I6 batch skips invalid approval and option ids alongside valid approval" {
    // @test(NET-APR-001.I6#76784fe6)
    // @test(NET-APR-001.I3#c1d58a35)
    const allocator = std.testing.allocator;

    const bad_approval_json =
        "[{\"id\":\"apr-ok\",\"title\":\"Valid\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"ok-allow\",\"label\":\"Allow\"},{\"id\":\"ok-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"--evil\",\"title\":\"Bad id\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"evil-allow\",\"label\":\"Allow\"}]}]";
    var fake_a = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = bad_approval_json });
    var store_a = try ApprovalStore.init(allocator, "s");
    defer store_a.deinit();
    try store_a.loadFromBackend(fake_a.asBackend());
    try store_a.toggleCheckAll();
    try std.testing.expectEqual(@as(usize, 2), store_a.checkedCount());

    const outcome_a = try store_a.approveBatch(fake_a.asBackend(), .host_user_key);
    try std.testing.expectEqual(@as(usize, 2), outcome_a.attempted);
    try std.testing.expectEqual(@as(usize, 1), outcome_a.succeeded);
    try std.testing.expectEqual(@as(usize, 1), outcome_a.failed);
    try std.testing.expectEqual(@as(usize, 1), fake_a.approval_responses);
    try std.testing.expectEqualStrings("apr-ok", fake_a.lastApprovalId());
    try std.testing.expectEqualStrings("ok-allow", fake_a.lastOptionId());
    try std.testing.expectEqual(@as(usize, 1), store_a.count());
    try std.testing.expectEqualStrings("--evil", store_a.itemAt(0).?.id());
    try std.testing.expect(!store_a.isChecked("apr-ok"));
    try std.testing.expect(store_a.isChecked("--evil"));
    try std.testing.expectEqual(@as(usize, 1), store_a.checkedCount());
    try std.testing.expectEqualStrings("\u{2713} Approved 1/2", store_a.success().?);
    const err_a = store_a.inlineError() orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, err_a, "Approved 1/2 (1 failed)") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_a, "invalid approval identifier") != null);
    try expectSafe(err_a);

    const bad_option_json =
        "[{\"id\":\"apr-ok\",\"title\":\"Valid\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"ok-allow\",\"label\":\"Allow\"},{\"id\":\"ok-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-badopt\",\"title\":\"Bad option\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"--evil\",\"label\":\"Allow\"}]}]";
    var fake_b = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = bad_option_json });
    var store_b = try ApprovalStore.init(allocator, "s");
    defer store_b.deinit();
    try store_b.loadFromBackend(fake_b.asBackend());
    try store_b.toggleCheckAll();
    try std.testing.expectEqual(@as(usize, 2), store_b.checkedCount());

    const outcome_b = try store_b.approveBatch(fake_b.asBackend(), .host_user_key);
    try std.testing.expectEqual(@as(usize, 2), outcome_b.attempted);
    try std.testing.expectEqual(@as(usize, 1), outcome_b.succeeded);
    try std.testing.expectEqual(@as(usize, 1), outcome_b.failed);
    try std.testing.expectEqual(@as(usize, 1), fake_b.approval_responses);
    try std.testing.expectEqualStrings("apr-ok", fake_b.lastApprovalId());
    try std.testing.expectEqualStrings("ok-allow", fake_b.lastOptionId());
    try std.testing.expectEqual(@as(usize, 1), store_b.count());
    try std.testing.expectEqualStrings("apr-badopt", store_b.itemAt(0).?.id());
    try std.testing.expect(!store_b.isChecked("apr-ok"));
    try std.testing.expect(store_b.isChecked("apr-badopt"));
    try std.testing.expectEqual(@as(usize, 1), store_b.checkedCount());
    try std.testing.expectEqualStrings("\u{2713} Approved 1/2", store_b.success().?);
    const err_b = store_b.inlineError() orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, err_b, "Approved 1/2 (1 failed)") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_b, "invalid option identifier") != null);
    try expectSafe(err_b);
}

test "NET-APR-001.I3 checklist and batch operations pass checkAllAllocationFailures" {
    // @test(NET-APR-001.I3#c1d58a35)
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = three_approvals_json });
            var store = try ApprovalStore.init(allocator, "s");
            defer store.deinit();
            try store.loadFromBackend(fake.asBackend());
            try store.toggleCheckedSelected();
            try store.toggleCheckAll();
            _ = try store.approveBatch(fake.asBackend(), .host_user_key);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "REVIEW-BUG network approval refresh resets selected grant option" {
    const allocator = std.testing.allocator;
    const json = try readFixture(allocator, "testdata/sbx/json/approval_ls.json");
    defer allocator.free(json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    var store = try ApprovalStore.init(allocator, "claude-demo");
    defer store.deinit();
    try store.loadFromBackend(fake.asBackend());
    store.cycleGrantNext();
    try std.testing.expectEqualStrings("opt-allow-persist", store.selectedGrantOption().?.id);
    const refreshed = try sandbox.json_parsers.parseApprovalLs(allocator, json);
    try store.replaceFromOwnedApprovals(refreshed);
    try std.testing.expectEqualStrings("opt-allow-persist", store.selectedGrantOption().?.id);
}

test "REVIEW-BUG network executeRespondPlan bypasses validation for hand-built plan" {
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    var plan = RespondPlan{ .mode = .grant, .is_batch = true };
    defer plan.deinit(allocator);
    try plan.targets.append(allocator, .{
        .id = try allocator.dupe(u8, "--evil"),
        .option_id = try allocator.dupe(u8, "--opt"),
        .title = try allocator.dupe(u8, "bad"),
    });
    var result = executeRespondPlan(allocator, fake.asBackend(), &plan, null);
    defer result.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), fake.approval_responses);
}

test "REVIEW-BUG network all-skipped invalid batch executes with undefined backend" {
    const allocator = std.testing.allocator;
    const json = "[{\"id\":\"--evil\",\"title\":\"Bad\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"allow\",\"label\":\"Allow\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    var store = try ApprovalStore.init(allocator, "s");
    defer store.deinit();
    try store.loadFromBackend(fake.asBackend());
    try store.toggleCheckAll();
    _ = try store.prepareRespondPlan(.host_user_key, .grant);
}
