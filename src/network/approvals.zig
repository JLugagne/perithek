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
/// @implements(NET-APR-001#26366fe1)
/// @implements(NET-APR-001.I1#e781e5c2)
/// @implements(NET-APR-001.I2#0a683dc0)
/// @implements(NET-APR-001.I3#15dcfa15)
/// @implements(NET-APR-001.I4#ff40903b)
/// @implements(NET-APR-001.I5#48c99ef5)
/// @implements(NET-APR-001.I6#76784fe6)
/// @implements(NET-APR-001.E1#de6b5000)
pub const ApprovalStore = struct {
    allocator: std.mem.Allocator,
    sandbox_name: []u8,
    items: std.ArrayListUnmanaged(ApprovalItem) = .empty,
    selected: usize = 0,
    notice_text: ?[]u8 = null,
    error_text: ?[]u8 = null,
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

    /// Free approvals, feedback strings and the sandbox name.
    pub fn deinit(self: *ApprovalStore) void {
        self.freeItems();
        if (self.notice_text) |text| self.allocator.free(text);
        if (self.error_text) |text| self.allocator.free(text);
        self.allocator.free(self.sandbox_name);
        self.notice_text = null;
        self.error_text = null;
        self.* = undefined;
    }

    fn freeItems(self: *ApprovalStore) void {
        for (self.items.items) |*item| item.request.deinit(self.allocator);
        self.items.deinit(self.allocator);
        self.items = .empty;
    }

    fn clearFeedback(self: *ApprovalStore) void {
        if (self.notice_text) |text| self.allocator.free(text);
        if (self.error_text) |text| self.allocator.free(text);
        self.notice_text = null;
        self.error_text = null;
    }

    fn setInlineNotice(self: *ApprovalStore, text: []const u8) Error!void {
        const clean = security.display.sanitizeUiText(self.allocator, text) catch return error.OutOfMemory;
        if (self.notice_text) |old| self.allocator.free(old);
        if (self.error_text) |old| {
            self.allocator.free(old);
            self.error_text = null;
        }
        self.notice_text = clean;
    }

    fn setInlineError(self: *ApprovalStore, text: []const u8) Error!void {
        const clean = security.display.sanitizeUiText(self.allocator, text) catch return error.OutOfMemory;
        if (self.error_text) |old| self.allocator.free(old);
        if (self.notice_text) |old| {
            self.allocator.free(old);
            self.notice_text = null;
        }
        self.error_text = clean;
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
            new_items.appendAssumeCapacity(.{ .request = request, .selected_grant = 0 });
        }
        if (owned.len > 0) self.allocator.free(owned);
        self.freeItems();
        self.items = new_items;
        if (self.items.items.len == 0) {
            self.selected = 0;
        } else if (self.selected >= self.items.items.len) {
            self.selected = self.items.items.len - 1;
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
        mode: enum { grant, dismiss },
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
        self.clearFeedback();

        switch (backend.respondApproval(self.allocator, item.request.id, option.id)) {
            .ok => {
                var removed = self.items.orderedRemove(self.selected);
                removed.request.deinit(self.allocator);
                if (self.items.items.len == 0) {
                    self.selected = 0;
                } else if (self.selected >= self.items.items.len) {
                    self.selected = self.items.items.len - 1;
                }
                self.responses +|= 1;
                self.counter_updates +|= 1;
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
                self.adoptFiltered(filtered) catch {};
            },
            .err => |be_val| {
                var be = be_val;
                be.deinit(self.allocator);
            },
        }
    }

    /// Approve the selected approval with its selected grant option (y).
    /// @implements(NET-APR-001.I3#15dcfa15)
    /// @implements(NET-APR-001.I4#ff40903b)
    /// @implements(NET-APR-001.I5#48c99ef5)
    /// @implements(NET-APR-001.I6#76784fe6)
    /// @implements(NET-APR-001.E1#de6b5000)
    pub fn approveSelected(self: *ApprovalStore, backend: sandbox.backend.SbxBackend, origin: security.authz.Origin) Error!ActionOutcome {
        return self.respondSelected(backend, origin, .grant);
    }

    /// Dismiss the selected approval with its dismiss option (x).
    /// @implements(NET-APR-001.I3#15dcfa15)
    /// @implements(NET-APR-001.I4#ff40903b)
    /// @implements(NET-APR-001.I5#48c99ef5)
    /// @implements(NET-APR-001.I6#76784fe6)
    /// @implements(NET-APR-001.E1#de6b5000)
    pub fn dismissSelected(self: *ApprovalStore, backend: sandbox.backend.SbxBackend, origin: security.authz.Origin) Error!ActionOutcome {
        return self.respondSelected(backend, origin, .dismiss);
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
    // @test(NET-APR-001.I3#15dcfa15)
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
    // @test(NET-APR-001.I3#15dcfa15)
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
    // @test(NET-APR-001.I3#15dcfa15)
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
    fn respondApproval(ctx: *anyopaque, allocator: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        const self: *FlakyRespondBackend = @ptrCast(@alignCast(ctx));
        self.respond_calls += 1;
        if (self.next_approvals_json) |json| self.fake.fixtures.approvals_json = json;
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
