const std = @import("std");
const security = @import("security");
const backend = @import("backend.zig");
const fake_backend = @import("fake_backend.zig");
const naming = @import("naming.zig");

const Allocator = std.mem.Allocator;

/// Maximum active sandbox name length (`SBX-NAM-001.I5`).
pub const max_sandbox_name_len: usize = naming.max_len;

fn allAsciiDigits(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (byte < '0' or byte > '9') return false;
    }
    return true;
}

/// Zero-allocation normalization of baseline host keys so `sbx events` hosts
/// carrying `:port` match bare `sbx policy log` hosts and vice versa.
/// Strips numeric `:port` from hostnames and bracketed IPv6 literals; leaves bare
/// IPv6 literals, non-numeric suffixes, and empty inputs unchanged.
/// @implements(SBX-EVT-001.I3#ff056c8d)
pub fn normalizeBaselineHost(host: []const u8) []const u8 {
    if (host.len == 0) return host;
    if (host[0] == '[') {
        const close = std.mem.indexOfScalar(u8, host, ']') orelse return host;
        const inside = host[1..close];
        if (inside.len == 0) return host;
        const rest = host[close + 1 ..];
        if (rest.len == 0) return inside;
        if (rest.len >= 2 and rest[0] == ':' and allAsciiDigits(rest[1..])) return inside;
        return host;
    }
    const colon = std.mem.indexOfScalar(u8, host, ':') orelse return host;
    if (colon == 0) return host;
    if (std.mem.indexOfScalar(u8, host[colon + 1 ..], ':') != null) return host;
    const port = host[colon + 1 ..];
    if (!allAsciiDigits(port)) return host;
    return host[0..colon];
}

/// Explicit domain error set for resynchronization and daemon sync state.
pub const Error = error{
    OutOfMemory,
    DaemonUnreachable,
    InvalidResponse,
    InvalidSandboxName,
};

/// Full resynchronization trigger kinds (`SBX-EVT-001.I3`).
pub const ResyncReason = enum(u3) {
    startup = 0,
    reconnect = 1,
    overflow = 2,
    recreation = 3,
};

/// Bitmask helper for atomic resync request coalescing.
pub fn bitForReason(reason: ResyncReason) u8 {
    return @as(u8, 1) << @backingInt(reason);
}

/// Reason the daemon is marked offline. Labels are static sanitized literals.
pub const OfflineCause = enum {
    stream_disconnected,
    daemon_unreachable,
    malformed_response,
    spawn_failed,
    command_failed,

    /// Returns static sanitized label for this offline cause.
    pub fn label(self: OfflineCause) []const u8 {
        return switch (self) {
            .stream_disconnected => "sbx event stream disconnected",
            .daemon_unreachable => "sandboxd unreachable",
            .malformed_response => "sbx response malformed",
            .spawn_failed => "failed to launch sbx",
            .command_failed => "sbx command failed",
        };
    }
};

/// Sanitized offline badge label rendered in the status bar (SBX-EVT-001.E2).
pub fn offlineBadgeLabel(offline: bool) []const u8 {
    return if (offline) "OFFLINE" else "";
}

/// Bounded exponential backoff step (SBX-EVT-001.I4). Never overflows u64.
pub fn nextBackoffMs(current_ms: u64, initial_ms: u64, max_ms: u64) u64 {
    const cap = @max(max_ms, @max(initial_ms, 1));
    if (current_ms == 0) return @min(@max(initial_ms, 1), cap);
    const doubled = current_ms *| 2;
    const grown = @max(doubled, current_ms +| 1);
    return @min(grown, cap);
}

/// Plain scalar + static-literal view of sync state. Contains no pointers to shared
/// mutable heap memory, so it can safely cross threads by value.
pub const Summary = struct {
    offline: bool = false,
    offline_label: []const u8 = "",
    offline_detail: []const u8 = "",
    unread_count: u64 = 0,
    open_approvals: usize = 0,
    total_alerts: u64 = 0,
    malformed_count: u64 = 0,
    queue_len: usize = 0,
    resync_pending: bool = false,
    resync_generation: u64 = 0,
    initialized: bool = false,
    dialog_open: bool = false,
    approval_epoch: u64 = 0,
};

fn freeBaselines(allocator: Allocator, map: *std.StringHashMapUnmanaged(u64)) void {
    var it = map.keyIterator();
    while (it.next()) |key| allocator.free(key.*);
    map.deinit(allocator);
    map.* = .empty;
}

fn dupeOwned(allocator: Allocator, text: []const u8) Error![]u8 {
    return allocator.dupe(u8, text) catch error.OutOfMemory;
}

fn dupeOptOwned(allocator: Allocator, text: ?[]const u8) Error!?[]u8 {
    if (text) |value| return try dupeOwned(allocator, value);
    return null;
}

fn cloneApproval(allocator: Allocator, item: *const backend.ApprovalRequest) Error!backend.ApprovalRequest {
    const id = try dupeOwned(allocator, item.id);
    errdefer allocator.free(id);
    const title = try dupeOwned(allocator, item.title);
    errdefer allocator.free(title);
    const detail = try dupeOptOwned(allocator, item.detail);
    errdefer if (detail) |v| allocator.free(v);
    const sandbox_name = try dupeOptOwned(allocator, item.sandbox_name);
    errdefer if (sandbox_name) |v| allocator.free(v);
    const created_at = try dupeOptOwned(allocator, item.created_at);
    errdefer if (created_at) |v| allocator.free(v);

    const options = try allocator.alloc(backend.ApprovalOption, item.options.len);
    errdefer allocator.free(options);
    var initialized: usize = 0;
    errdefer for (options[0..initialized]) |*opt| opt.deinit(allocator);
    for (item.options, 0..) |opt, i| {
        const oid = try dupeOwned(allocator, opt.id);
        errdefer allocator.free(oid);
        const olabel = try dupeOwned(allocator, opt.label);
        errdefer allocator.free(olabel);
        options[i] = .{ .id = oid, .label = olabel };
        initialized += 1;
    }

    return .{
        .id = id,
        .title = title,
        .detail = detail,
        .sandbox_name = sandbox_name,
        .created_at = created_at,
        .options = options,
    };
}

fn cloneApprovalsDeep(allocator: Allocator, items: []const backend.ApprovalRequest) Error![]backend.ApprovalRequest {
    if (items.len == 0) return &.{};
    const out = try allocator.alloc(backend.ApprovalRequest, items.len);
    errdefer allocator.free(out);
    var initialized: usize = 0;
    errdefer for (out[0..initialized]) |*item| item.deinit(allocator);
    for (items, 0..) |*src, i| {
        out[i] = try cloneApproval(allocator, src);
        initialized += 1;
    }
    return out;
}

fn cloneNetworkLogEntry(allocator: Allocator, item: *const backend.NetworkLogEntry) Error!backend.NetworkLogEntry {
    const host = try dupeOwned(allocator, item.host);
    errdefer allocator.free(host);
    const sandbox_id = try dupeOptOwned(allocator, item.sandbox_id);
    errdefer if (sandbox_id) |v| allocator.free(v);
    const proxy_type = try dupeOptOwned(allocator, item.proxy_type);
    errdefer if (proxy_type) |v| allocator.free(v);
    const rule = try dupeOptOwned(allocator, item.rule);
    errdefer if (rule) |v| allocator.free(v);
    const reason = try dupeOptOwned(allocator, item.reason);
    errdefer if (reason) |v| allocator.free(v);
    const first_seen = try dupeOptOwned(allocator, item.first_seen);
    errdefer if (first_seen) |v| allocator.free(v);
    const last_seen = try dupeOptOwned(allocator, item.last_seen);
    errdefer if (last_seen) |v| allocator.free(v);

    return .{
        .host = host,
        .decision = item.decision,
        .sandbox_id = sandbox_id,
        .proxy_type = proxy_type,
        .rule = rule,
        .reason = reason,
        .count = item.count,
        .first_seen = first_seen,
        .last_seen = last_seen,
    };
}

fn cloneNetworkLogDeep(allocator: Allocator, items: []const backend.NetworkLogEntry) Error![]backend.NetworkLogEntry {
    if (items.len == 0) return &.{};
    const out = try allocator.alloc(backend.NetworkLogEntry, items.len);
    errdefer allocator.free(out);
    var initialized: usize = 0;
    errdefer for (out[0..initialized]) |*item| item.deinit(allocator);
    for (items, 0..) |*src, i| {
        out[i] = try cloneNetworkLogEntry(allocator, src);
        initialized += 1;
    }
    return out;
}

// Immutable ref-counted snapshot boxes. Pointer swaps and `acquire` (refcount fetchAdd) run
// inside short spin-lock critical sections with ZERO heap allocation and ZERO deallocation.
// `release` may free memory on the final reference and MUST be called OUTSIDE all spin locks.

const ApprovalsBox = struct {
    rc: std.atomic.Value(u32) = .init(1),
    allocator: Allocator,
    items: []backend.ApprovalRequest,

    /// Atomically adds one reference; performs no allocation and safe under spin lock.
    pub fn acquire(self: *ApprovalsBox) void {
        _ = self.rc.fetchAdd(1, .monotonic);
    }

    /// Atomically drops one reference; frees contents on final drop (call ONLY outside locks).
    pub fn release(self: *ApprovalsBox) void {
        if (self.rc.fetchSub(1, .acq_rel) == 1) {
            backend.freeItems(backend.ApprovalRequest, self.allocator, self.items);
            self.allocator.destroy(self);
        }
    }

    /// Wraps owned `items` into a box (rc = 1); consumes `items` on both success and OOM.
    pub fn fromOwnedSlice(allocator: Allocator, items: []backend.ApprovalRequest) error{OutOfMemory}!*ApprovalsBox {
        const box = allocator.create(ApprovalsBox) catch |err| {
            backend.freeItems(backend.ApprovalRequest, allocator, items);
            return err;
        };
        box.* = .{ .allocator = allocator, .items = items };
        return box;
    }

    /// Deep-clones immutable `items` into caller-owned slice on `allocator`.
    pub fn cloneItems(self: *const ApprovalsBox, allocator: Allocator) Error![]backend.ApprovalRequest {
        return cloneApprovalsDeep(allocator, self.items);
    }

    /// Deep-clones into a brand-new ref-counted box on `allocator`.
    pub fn deepCloneBox(self: *const ApprovalsBox, allocator: Allocator) Error!*ApprovalsBox {
        const cloned = try cloneApprovalsDeep(allocator, self.items);
        return fromOwnedSlice(allocator, cloned);
    }
};

const NetworkLogBox = struct {
    rc: std.atomic.Value(u32) = .init(1),
    allocator: Allocator,
    items: []backend.NetworkLogEntry,

    /// Atomically adds one reference; performs no allocation and safe under spin lock.
    pub fn acquire(self: *NetworkLogBox) void {
        _ = self.rc.fetchAdd(1, .monotonic);
    }

    /// Atomically drops one reference; frees contents on final drop (call ONLY outside locks).
    pub fn release(self: *NetworkLogBox) void {
        if (self.rc.fetchSub(1, .acq_rel) == 1) {
            backend.freeItems(backend.NetworkLogEntry, self.allocator, self.items);
            self.allocator.destroy(self);
        }
    }

    /// Wraps owned `items` into a box (rc = 1); consumes `items` on both success and OOM.
    pub fn fromOwnedSlice(allocator: Allocator, items: []backend.NetworkLogEntry) error{OutOfMemory}!*NetworkLogBox {
        const box = allocator.create(NetworkLogBox) catch |err| {
            backend.freeItems(backend.NetworkLogEntry, allocator, items);
            return err;
        };
        box.* = .{ .allocator = allocator, .items = items };
        return box;
    }

    /// Deep-clones immutable `items` into caller-owned slice on `allocator`.
    pub fn cloneItems(self: *const NetworkLogBox, allocator: Allocator) Error![]backend.NetworkLogEntry {
        return cloneNetworkLogDeep(allocator, self.items);
    }

    /// Deep-clones into a brand-new ref-counted box on `allocator`.
    pub fn deepCloneBox(self: *const NetworkLogBox, allocator: Allocator) Error!*NetworkLogBox {
        const cloned = try cloneNetworkLogDeep(allocator, self.items);
        return fromOwnedSlice(allocator, cloned);
    }
};

/// Copy-on-write baseline map box: once published, keys and hash buckets never mutate;
/// values change only via atomic RMW. Cloners holding a reference read `map` outside locks.
const BaselinesBox = struct {
    rc: std.atomic.Value(u32) = .init(1),
    allocator: Allocator,
    map: std.StringHashMapUnmanaged(u64) = .empty,

    /// Atomically adds one reference; performs no allocation and safe under spin lock.
    pub fn acquire(self: *BaselinesBox) void {
        _ = self.rc.fetchAdd(1, .monotonic);
    }

    /// Atomically drops one reference; frees map on final drop (call ONLY outside locks).
    pub fn release(self: *BaselinesBox) void {
        if (self.rc.fetchSub(1, .acq_rel) == 1) {
            freeBaselines(self.allocator, &self.map);
            self.allocator.destroy(self);
        }
    }

    /// Creates an empty baseline map box with rc = 1 on `allocator`.
    pub fn createEmpty(allocator: Allocator) error{OutOfMemory}!*BaselinesBox {
        return fromOwnedMap(allocator, .empty);
    }

    /// Wraps owned `map` (rc = 1) on success; on OOM returns error leaving `map` ownership with caller.
    pub fn fromOwnedMap(allocator: Allocator, map: std.StringHashMapUnmanaged(u64)) error{OutOfMemory}!*BaselinesBox {
        const box = try allocator.create(BaselinesBox);
        box.* = .{ .allocator = allocator, .map = map };
        return box;
    }

    /// Builds a staged copy of `self.map` (values read atomically) plus the normalized `host`
    /// update `max(old +| 1, count orelse 0)` when non-empty. Performs all allocations on
    /// `allocator` outside any lock. Caller owns returned rc = 1 reference.
    pub fn stagedWithHost(self: *const BaselinesBox, allocator: Allocator, host: ?[]const u8, count: ?u64) error{OutOfMemory}!*BaselinesBox {
        const box = try createEmpty(allocator);
        errdefer box.release();

        var it = self.map.iterator();
        while (it.next()) |entry| {
            const existing_count = @atomicLoad(u64, entry.value_ptr, .monotonic);
            {
                const key_copy = try allocator.dupe(u8, entry.key_ptr.*);
                errdefer allocator.free(key_copy);
                try box.map.put(allocator, key_copy, existing_count);
            }
        }

        if (host) |raw_host| {
            const h = normalizeBaselineHost(raw_host);
            if (h.len > 0) {
                const reported = count orelse 0;
                if (box.map.getPtr(h)) |existing| {
                    existing.* = @max(existing.* +| 1, reported);
                } else {
                    {
                        const key_copy = try allocator.dupe(u8, h);
                        errdefer allocator.free(key_copy);
                        try box.map.put(allocator, key_copy, @max(1, reported));
                    }
                }
            }
        }
        return box;
    }

    /// Deep-clones the baseline map into a brand-new box on `allocator` (no host increment).
    pub fn deepCloneBox(self: *const BaselinesBox, allocator: Allocator) error{OutOfMemory}!*BaselinesBox {
        return self.stagedWithHost(allocator, null, null);
    }
};

/// Staged full-resync result fetched from SbxBackend outside any lock. Boxes hold one reference each.
pub const Snapshot = struct {
    found_in_ls: bool = false,
    status: []u8 = &.{},
    approvals_box: ?*ApprovalsBox = null,
    network_log_box: ?*NetworkLogBox = null,
    baselines_box: ?*BaselinesBox = null,

    /// Releases owned boxes and status slice. Caller must NOT hold a spin lock.
    pub fn deinit(self: *Snapshot, allocator: Allocator) void {
        if (self.status.len > 0) allocator.free(self.status);
        if (self.approvals_box) |b| b.release();
        if (self.network_log_box) |b| b.release();
        if (self.baselines_box) |b| b.release();
        self.* = .{};
    }

    /// Deep-clones this snapshot into caller-allocator-owned boxes outside any lock.
    pub fn clone(self: *const Snapshot, allocator: Allocator) Error!Snapshot {
        var out: Snapshot = .{ .found_in_ls = self.found_in_ls };
        errdefer out.deinit(allocator);
        if (self.status.len > 0) out.status = try dupeOwned(allocator, self.status);
        if (self.approvals_box) |b| out.approvals_box = try b.deepCloneBox(allocator);
        if (self.network_log_box) |b| out.network_log_box = try b.deepCloneBox(allocator);
        if (self.baselines_box) |b| out.baselines_box = try b.deepCloneBox(allocator);
        return out;
    }

    /// Returns the staged baseline count for normalized `host` (0 when absent).
    pub fn baselineFor(self: *const Snapshot, host: []const u8) u64 {
        if (self.baselines_box) |b| {
            if (b.map.getPtr(normalizeBaselineHost(host))) |p| return @atomicLoad(u64, p, .monotonic);
        }
        return 0;
    }
};

/// Previous owned slices/box references swapped out under lock and released AFTER unlocking.
pub const Retired = struct {
    status: []u8 = &.{},
    approvals_box: ?*ApprovalsBox = null,
    network_log_box: ?*NetworkLogBox = null,
    baselines_box: ?*BaselinesBox = null,

    /// Frees/releases retired state. Caller MUST NOT hold a spin lock (performs deallocations).
    pub fn deinit(self: *Retired, allocator: Allocator) void {
        if (self.status.len > 0) allocator.free(self.status);
        if (self.approvals_box) |b| b.release();
        if (self.network_log_box) |b| b.release();
        if (self.baselines_box) |b| b.release();
        self.* = .{};
    }
};

fn approvalForSandbox(item: *const backend.ApprovalRequest, sandbox_name: []const u8) bool {
    if (item.sandbox_name) |name| return std.mem.eql(u8, name, sandbox_name);
    return false;
}

/// Filters owned approvals from `listApprovals` to the active sandbox, consuming
/// `items` on both success and error paths. Returned slice has exact owned length.
pub fn filterActiveApprovals(allocator: Allocator, items: []backend.ApprovalRequest, sandbox_name: []const u8) Error![]backend.ApprovalRequest {
    var keep_count: usize = 0;
    for (items) |*item| {
        if (approvalForSandbox(item, sandbox_name)) keep_count += 1;
    }
    if (keep_count == 0) {
        backend.freeItems(backend.ApprovalRequest, allocator, items);
        return &.{};
    }

    const out = allocator.alloc(backend.ApprovalRequest, keep_count) catch |err| {
        backend.freeItems(backend.ApprovalRequest, allocator, items);
        return err;
    };
    var write_idx: usize = 0;
    for (items) |item| {
        if (approvalForSandbox(&item, sandbox_name)) {
            out[write_idx] = item;
            write_idx += 1;
        } else {
            var old = item;
            old.deinit(allocator);
        }
    }
    // Free only the original backing array; moved items' strings are now owned by `out`.
    allocator.free(items);
    return out;
}

fn failFromBackend(allocator: Allocator, be: backend.BackendError, failure_cause: *?OfflineCause) Error {
    const kind = be.kind;
    var owned = be;
    owned.deinit(allocator);
    return switch (kind) {
        .malformed_json, .missing_field, .invalid_field_type => blk: {
            failure_cause.* = .malformed_response;
            break :blk error.InvalidResponse;
        },
        .missing_executable, .spawn_failed => blk: {
            failure_cause.* = .spawn_failed;
            break :blk error.DaemonUnreachable;
        },
        .non_zero_exit, .invalid_argument, .secret_submission_failed => blk: {
            failure_cause.* = .command_failed;
            break :blk error.DaemonUnreachable;
        },
        .io_failed => blk: {
            failure_cause.* = .daemon_unreachable;
            break :blk error.DaemonUnreachable;
        },
    };
}

/// Runs `ls`, `policy approval ls`, and `policy log <sandbox>` through `SbxBackend`
/// (all `--no-input --json` in the CLI adapter). Performs all I/O and allocations
/// outside any lock. On error frees partial work, sets `failure_cause`, and leaves
/// caller state untouched.
/// @implements(SBX-EVT-001.I3#ff056c8d)
pub fn fetchSnapshot(allocator: Allocator, sx: backend.SbxBackend, sandbox_name: []const u8, failure_cause: *?OfflineCause) Error!Snapshot {
    failure_cause.* = null;
    var snap: Snapshot = .{};
    errdefer snap.deinit(allocator);

    const sb_items = switch (sx.listSandboxes(allocator)) {
        .ok => |items| items,
        .err => |be| return failFromBackend(allocator, be, failure_cause),
    };
    defer backend.freeItems(backend.SandboxInfo, allocator, sb_items);
    for (sb_items) |*info| {
        if (std.mem.eql(u8, info.name, sandbox_name)) {
            snap.found_in_ls = true;
            snap.status = security.display.sanitizeUiText(allocator, info.status) catch return error.OutOfMemory;
            break;
        }
    }

    const ap_items = switch (sx.listApprovals(allocator)) {
        .ok => |items| items,
        .err => |be| return failFromBackend(allocator, be, failure_cause),
    };
    const filtered_approvals = try filterActiveApprovals(allocator, ap_items, sandbox_name);
    snap.approvals_box = try ApprovalsBox.fromOwnedSlice(allocator, filtered_approvals);

    const log_items = switch (sx.loadNetworkLog(allocator, sandbox_name)) {
        .ok => |items| items,
        .err => |be| return failFromBackend(allocator, be, failure_cause),
    };
    snap.network_log_box = try NetworkLogBox.fromOwnedSlice(allocator, log_items);

    var bmap: std.StringHashMapUnmanaged(u64) = .empty;
    errdefer freeBaselines(allocator, &bmap);
    for (snap.network_log_box.?.items) |*entry| {
        if (entry.decision != .deny) continue;
        const amount: u64 = if (entry.count == 0) 1 else entry.count;
        const normalized = normalizeBaselineHost(entry.host);
        if (bmap.getPtr(normalized)) |existing| {
            existing.* +|= amount;
        } else {
            const key = try dupeOwned(allocator, normalized);
            errdefer allocator.free(key);
            try bmap.put(allocator, key, amount);
        }
    }
    snap.baselines_box = try BaselinesBox.fromOwnedMap(allocator, bmap);
    bmap = .empty; // ownership moved into snap.baselines_box

    return snap;
}

/// Owned sync state. Externally synchronized (no internal mutex); `applySnapshot`,
/// `applyApprovalsOnly` and `resetForRecreation` perform zero allocations and zero frees so
/// callers can hold a short spin lock only for pointer swaps and scalar updates, then call
/// `Retired.deinit` after unlocking.
/// @implements(SBX-EVT-001.I3#ff056c8d)
/// @implements(SBX-EVT-001.E2#0f84bba9)
pub const ResyncState = struct {
    allocator: Allocator,
    active_sandbox: []u8,
    found_in_ls: bool = false,
    status: []u8 = &.{},
    approvals_box: *ApprovalsBox,
    network_log_box: *NetworkLogBox,
    baselines_box: *BaselinesBox,
    empty_approvals_box: *ApprovalsBox,
    empty_network_log_box: *NetworkLogBox,
    empty_baselines_box: *BaselinesBox,
    baselines_version: u64 = 0,
    unread_count: u64 = 0,
    malformed_count: u64 = 0,
    offline: bool = false,
    offline_cause: ?OfflineCause = null,
    initialized: bool = false,
    dialog_open: bool = false,
    resync_generation: u64 = 0,
    approval_epoch: u64 = 0,

    /// Initializes empty boxed state for `sandbox_name`. Caller calls `deinit` outside locks.
    pub fn init(allocator: Allocator, sandbox_name: []const u8) error{ OutOfMemory, InvalidSandboxName }!ResyncState {
        naming.validate(sandbox_name) catch return error.InvalidSandboxName;
        const active = try allocator.dupe(u8, sandbox_name);
        errdefer allocator.free(active);

        const empty_ap = try ApprovalsBox.fromOwnedSlice(allocator, &.{});
        errdefer empty_ap.release();
        const empty_nl = try NetworkLogBox.fromOwnedSlice(allocator, &.{});
        errdefer empty_nl.release();
        const empty_bl = try BaselinesBox.createEmpty(allocator);
        errdefer empty_bl.release();

        // Acquire second reference for each state slot; `empty_*` fields keep the first reference.
        // Infallible from here on so error cleanup above stays exact.
        empty_ap.acquire();
        empty_nl.acquire();
        empty_bl.acquire();

        return .{
            .allocator = allocator,
            .active_sandbox = active,
            .approvals_box = empty_ap,
            .network_log_box = empty_nl,
            .baselines_box = empty_bl,
            .empty_approvals_box = empty_ap,
            .empty_network_log_box = empty_nl,
            .empty_baselines_box = empty_bl,
        };
    }

    /// Releases all owned boxes, status and sandbox name. Caller must NOT hold a spin lock.
    pub fn deinit(self: *ResyncState) void {
        if (self.active_sandbox.len > 0) self.allocator.free(self.active_sandbox);
        if (self.status.len > 0) self.allocator.free(self.status);
        self.approvals_box.release();
        self.network_log_box.release();
        self.baselines_box.release();
        self.empty_approvals_box.release();
        self.empty_network_log_box.release();
        self.empty_baselines_box.release();
        self.active_sandbox = &.{};
        self.status = &.{};
    }

    /// Returns the active sandbox name slice (owned by state, never swapped after init).
    pub fn activeSandbox(self: *const ResyncState) []const u8 {
        return self.active_sandbox;
    }

    /// Commits a staged full snapshot. `snap` is reset to empty on return.
    /// Performs zero allocations and zero frees; caller releases returned `Retired` outside its lock.
    pub fn applySnapshot(self: *ResyncState, reason: ResyncReason, snap: *Snapshot) Retired {
        const old_ap = self.approvals_box;
        const old_nl = self.network_log_box;
        const old_bl = self.baselines_box;

        var positive_delta: u64 = 0;
        if (reason == .reconnect or reason == .overflow) {
            if (snap.baselines_box) |new_b| {
                var it = new_b.map.iterator();
                while (it.next()) |entry| {
                    const old_count: u64 = if (old_bl.map.getPtr(entry.key_ptr.*)) |p| @atomicLoad(u64, p, .monotonic) else 0;
                    const new_count = @atomicLoad(u64, entry.value_ptr, .monotonic);
                    if (new_count > old_count) positive_delta +|= (new_count - old_count);
                }
            }
        }

        const new_ap = if (snap.approvals_box) |b| b else blk: {
            self.empty_approvals_box.acquire();
            break :blk self.empty_approvals_box;
        };
        const new_nl = if (snap.network_log_box) |b| b else blk: {
            self.empty_network_log_box.acquire();
            break :blk self.empty_network_log_box;
        };
        const new_bl = if (snap.baselines_box) |b| b else blk: {
            self.empty_baselines_box.acquire();
            break :blk self.empty_baselines_box;
        };

        const retired: Retired = .{
            .status = self.status,
            .approvals_box = old_ap,
            .network_log_box = old_nl,
            .baselines_box = old_bl,
        };

        self.found_in_ls = snap.found_in_ls;
        self.status = snap.status;
        self.approvals_box = new_ap;
        self.network_log_box = new_nl;
        self.baselines_box = new_bl;
        self.baselines_version +%= 1;
        snap.* = .{};

        if ((reason == .reconnect or reason == .overflow) and !self.dialog_open) {
            self.unread_count +|= positive_delta;
        }
        self.offline = false;
        self.offline_cause = null;
        self.initialized = true;
        self.resync_generation +|= 1;
        self.approval_epoch +|= 1;
        return retired;
    }

    /// Wraps owned `filtered_items` into a ref-counted box OUTSIDE any lock (consumes items on success and OOM).
    pub fn stageApprovalsBox(self: *const ResyncState, filtered_items: []backend.ApprovalRequest) Error!*ApprovalsBox {
        return ApprovalsBox.fromOwnedSlice(self.allocator, filtered_items);
    }

    /// Swaps pre-staged `new_box` (takes ownership of caller's 1 ref) for current approvals box.
    /// Performs zero allocations and zero frees; caller releases returned `Retired` outside lock.
    pub fn applyApprovalsOnly(self: *ResyncState, new_box: *ApprovalsBox) Retired {
        const old_ap = self.approvals_box;
        self.approvals_box = new_box;
        self.approval_epoch +|= 1;
        return .{ .approvals_box = old_ap };
    }

    /// Clears stale approvals and resets per-host baselines on sandbox recreation (zero alloc/free under lock).
    pub fn resetForRecreation(self: *ResyncState) Retired {
        const old_ap = self.approvals_box;
        const old_bl = self.baselines_box;
        self.empty_approvals_box.acquire();
        self.empty_baselines_box.acquire();
        self.approvals_box = self.empty_approvals_box;
        self.baselines_box = self.empty_baselines_box;
        self.baselines_version +%= 1;
        self.approval_epoch +|= 1;
        return .{ .approvals_box = old_ap, .baselines_box = old_bl };
    }

    /// Marks daemon offline while keeping all last known state (`SBX-EVT-001.E2`).
    pub fn markOffline(self: *ResyncState, cause: OfflineCause) void {
        self.offline = true;
        self.offline_cause = cause;
    }

    /// Increments the clamped u64 malformed-line diagnostic counter.
    pub fn recordMalformed(self: *ResyncState) void {
        self.malformed_count +|= 1;
    }

    /// Standalone (externally synchronized) live-block update. Caller must NOT hold a spin lock:
    /// stages a new baseline map outside lock and releases the old box after swapping.
    pub fn applyLiveBlocked(self: *ResyncState, host: ?[]const u8) error{OutOfMemory}!void {
        return self.applyLiveBlockedCount(host, null);
    }

    /// Live-block update with optional coalesced `data.count` reconciliation.
    pub fn applyLiveBlockedCount(self: *ResyncState, host: ?[]const u8, count: ?u64) error{OutOfMemory}!void {
        if (host) |raw_host| {
            const h = normalizeBaselineHost(raw_host);
            if (h.len > 0) {
                const new_box = try self.baselines_box.stagedWithHost(self.allocator, h, count);
                const old_box = self.baselines_box;
                self.baselines_box = new_box;
                self.baselines_version +%= 1;
                old_box.release();
                if (!self.dialog_open) self.unread_count +|= 1;
                return;
            }
        }
        if (!self.dialog_open) self.unread_count +|= 1;
    }

    /// Tracks dialog open state: entering resets unread_count; alerts while open do not increment it.
    pub fn setDialogOpen(self: *ResyncState, open: bool) void {
        self.dialog_open = open;
        if (open) self.unread_count = 0;
    }

    /// Resets unread counter to zero.
    pub fn clearUnread(self: *ResyncState) void {
        self.unread_count = 0;
    }

    /// Returns current baseline count for normalized `host` via atomic load.
    pub fn baselineForHost(self: *const ResyncState, host: []const u8) u64 {
        if (self.baselines_box.map.getPtr(normalizeBaselineHost(host))) |p| return @atomicLoad(u64, p, .monotonic);
        return 0;
    }

    /// Copies sanitized sandbox status into caller buffer; never returns shared pointers.
    pub fn copyStatus(self: *const ResyncState, dest: []u8) []const u8 {
        const n = @min(dest.len, self.status.len);
        @memcpy(dest[0..n], self.status[0..n]);
        return dest[0..n];
    }

    /// Returns a scalar-only snapshot of current sync counters and offline indicator.
    pub fn summary(self: *const ResyncState) Summary {
        const ap_len = self.approvals_box.items.len;
        const total = @as(u64, @intCast(@min(ap_len, std.math.maxInt(u64)))) +| self.unread_count;
        return .{
            .offline = self.offline,
            .offline_label = offlineBadgeLabel(self.offline),
            .offline_detail = if (self.offline_cause) |cause| cause.label() else "",
            .unread_count = self.unread_count,
            .open_approvals = ap_len,
            .total_alerts = total,
            .malformed_count = self.malformed_count,
            .resync_generation = self.resync_generation,
            .initialized = self.initialized,
            .dialog_open = self.dialog_open,
            .approval_epoch = self.approval_epoch,
        };
    }

    /// Deep-clones current approvals into `allocator` (caller owns result; call outside locks).
    pub fn cloneApprovals(self: *const ResyncState, allocator: Allocator) Error![]backend.ApprovalRequest {
        return self.approvals_box.cloneItems(allocator);
    }

    /// Deep-clones current network log into `allocator` (caller owns result; call outside locks).
    pub fn cloneNetworkLog(self: *const ResyncState, allocator: Allocator) Error![]backend.NetworkLogEntry {
        return self.network_log_box.cloneItems(allocator);
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn readFixture(allocator: Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
}

fn applyResyncSync(allocator: Allocator, sx: backend.SbxBackend, state: *ResyncState, reason: ResyncReason) !void {
    var cause: ?OfflineCause = null;
    var snap = fetchSnapshot(allocator, sx, state.activeSandbox(), &cause) catch |err| {
        state.markOffline(cause orelse .daemon_unreachable);
        return err;
    };
    defer snap.deinit(allocator);
    var retired = state.applySnapshot(reason, &snap);
    retired.deinit(allocator);
}

fn dupeOptAlloc(allocator: Allocator, text: ?[]const u8) !?[]u8 {
    if (text) |value| return try allocator.dupe(u8, value);
    return null;
}

fn allocApproval(allocator: Allocator, id: []const u8, title: []const u8, sandbox_name: ?[]const u8, opts: []const [2][]const u8) !backend.ApprovalRequest {
    const owned_id = try allocator.dupe(u8, id);
    errdefer allocator.free(owned_id);
    const owned_title = try allocator.dupe(u8, title);
    errdefer allocator.free(owned_title);
    const owned_sandbox = try dupeOptAlloc(allocator, sandbox_name);
    errdefer if (owned_sandbox) |v| allocator.free(v);

    const option_list = try allocator.alloc(backend.ApprovalOption, opts.len);
    errdefer allocator.free(option_list);
    var initialized: usize = 0;
    errdefer for (option_list[0..initialized]) |*o| o.deinit(allocator);
    for (opts, 0..) |pair, i| {
        const oid = try allocator.dupe(u8, pair[0]);
        errdefer allocator.free(oid);
        const olabel = try allocator.dupe(u8, pair[1]);
        errdefer allocator.free(olabel);
        option_list[i] = .{ .id = oid, .label = olabel };
        initialized += 1;
    }
    return .{
        .id = owned_id,
        .title = owned_title,
        .sandbox_name = owned_sandbox,
        .options = option_list,
    };
}

const RecordingBackend = struct {
    const Op = enum { ls, approvals, log, mutation };

    fake: *fake_backend.FakeSbxBackend,
    order: [128]Op = undefined,
    order_len: usize = 0,
    stderr_on_error: bool = false,
    mutation_calls: usize = 0,

    fn record(self: *RecordingBackend, op: Op) void {
        if (self.order_len < self.order.len) {
            self.order[self.order_len] = op;
            self.order_len += 1;
        }
    }

    fn listSandboxes(ctx: *anyopaque, allocator: Allocator) backend.Outcome([]backend.SandboxInfo) {
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
        self.record(.ls);
        return self.fake.asBackend().listSandboxes(allocator);
    }
    fn loadNetworkLog(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8) backend.Outcome([]backend.NetworkLogEntry) {
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
        self.record(.log);
        const out = self.fake.asBackend().loadNetworkLog(allocator, sandbox);
        return switch (out) {
            .ok => |v| .{ .ok = v },
            .err => |e| blk: {
                if (!self.stderr_on_error) break :blk .{ .err = e };
                var owned = e;
                owned.stderr = allocator.dupe(u8, "\x1b[31mboom\x1b[0m\r\n") catch null;
                break :blk .{ .err = owned };
            },
        };
    }
    fn listPolicies(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8) backend.Outcome([]backend.PolicyRule) {
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().listPolicies(allocator, sandbox);
    }
    fn listApprovals(ctx: *anyopaque, allocator: Allocator) backend.Outcome([]backend.ApprovalRequest) {
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
        self.record(.approvals);
        return self.fake.asBackend().listApprovals(allocator);
    }
    fn respondApproval(ctx: *anyopaque, allocator: Allocator, id: []const u8, opt: []const u8) backend.Outcome(void) {
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
        self.mutation_calls += 1;
        self.record(.mutation);
        return self.fake.asBackend().respondApproval(allocator, id, opt);
    }
    fn listSecrets(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8) backend.Outcome([]backend.SecretEntry) {
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().listSecrets(allocator, sandbox);
    }
    fn setSecret(ctx: *anyopaque, allocator: Allocator, service: []const u8, opts: backend.SetSecretOptions, secret: ?*@import("security").secret_buf.DefaultSecretBuffer) backend.Outcome(void) {
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
        self.mutation_calls += 1;
        return self.fake.asBackend().setSecret(allocator, service, opts, secret);
    }
    fn removeSecret(ctx: *anyopaque, allocator: Allocator, service: []const u8, sandbox: []const u8) backend.Outcome(void) {
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
        self.mutation_calls += 1;
        return self.fake.asBackend().removeSecret(allocator, service, sandbox);
    }
    fn allowNetwork(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8, host: []const u8) backend.Outcome(void) {
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
        self.mutation_calls += 1;
        self.record(.mutation);
        return self.fake.asBackend().allowNetwork(allocator, sandbox, host);
    }
    fn denyNetwork(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8, host: []const u8) backend.Outcome(void) {
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
        self.mutation_calls += 1;
        self.record(.mutation);
        return self.fake.asBackend().denyNetwork(allocator, sandbox, host);
    }
    fn removeNetworkRule(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8, sel: backend.RemoveRuleSelector) backend.Outcome(void) {
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
        self.mutation_calls += 1;
        return self.fake.asBackend().removeNetworkRule(allocator, sandbox, sel);
    }
    fn removeEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8) backend.Outcome(void) {
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
        self.mutation_calls += 1;
        return self.fake.asBackend().removeEnvironment(allocator, paths);
    }
    fn runEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, args: []const []const u8) backend.Outcome(void) {
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
        self.mutation_calls += 1;
        return self.fake.asBackend().runEnvironment(allocator, paths, args);
    }
    fn execEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, args: []const []const u8) backend.Outcome(void) {
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
        self.mutation_calls += 1;
        return self.fake.asBackend().execEnvironment(allocator, paths, args);
    }
    fn streamEvents(ctx: *anyopaque, allocator: Allocator, cb: backend.EventCallback) backend.Outcome(void) {
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().streamEvents(allocator, cb);
    }

    const vtable = backend.SbxBackend.VTable{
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

    fn asBackend(self: *RecordingBackend) backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }
};

test "SBX-EVT-001.I3 startup resync sets baselines and filters approvals without unread increment" {
    // @test(SBX-EVT-001.I3#ff056c8d)
    const allocator = std.testing.allocator;
    const ls_json = try readFixture(allocator, "testdata/sbx/json/ls.json");
    defer allocator.free(ls_json);
    const log_json = try readFixture(allocator, "testdata/sbx/json/policy_log.json");
    defer allocator.free(log_json);
    const approvals_json = try readFixture(allocator, "testdata/sbx/json/approval_ls.json");
    defer allocator.free(approvals_json);

    var fake = fake_backend.FakeSbxBackend.init(.{ .ls_json = ls_json, .policy_log_json = log_json, .approvals_json = approvals_json });
    var rec = RecordingBackend{ .fake = &fake };
    var state = try ResyncState.init(allocator, "claude-demo");
    defer state.deinit();

    try applyResyncSync(allocator, rec.asBackend(), &state, .startup);

    try std.testing.expectEqual(@as(usize, 3), rec.order_len);
    try std.testing.expectEqual(RecordingBackend.Op.ls, rec.order[0]);
    try std.testing.expectEqual(RecordingBackend.Op.approvals, rec.order[1]);
    try std.testing.expectEqual(RecordingBackend.Op.log, rec.order[2]);

    const s = state.summary();
    try std.testing.expect(s.initialized);
    try std.testing.expect(!s.offline);
    try std.testing.expectEqualStrings("", s.offline_label);
    try std.testing.expectEqual(@as(u64, 0), s.unread_count);
    try std.testing.expectEqual(@as(usize, 1), s.open_approvals); // only apr-123 for claude-demo
    try std.testing.expectEqualStrings("apr-123", state.approvals_box.items[0].id);
    try std.testing.expectEqual(@as(usize, 3), state.approvals_box.items[0].options.len);
    var status_buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("running", state.copyStatus(&status_buf));
    try std.testing.expectEqual(@as(u64, 3), state.baselineForHost("registry.npmjs.org"));
    try std.testing.expectEqual(@as(u64, 1), state.baselineForHost("ads.example.com"));
    // Allowed log entries must NOT contribute to blocked per-host baselines.
    try std.testing.expectEqual(@as(u64, 0), state.baselineForHost("api.example.com"));
    try std.testing.expectEqual(@as(usize, 1), rec.fake.list_sandboxes_calls);
    try std.testing.expectEqual(@as(usize, 1), rec.fake.approval_list_calls);
    try std.testing.expectEqual(@as(usize, 1), rec.fake.network_log_loads);
    try std.testing.expectEqualStrings("claude-demo", fake.lastSandbox());

    // Name length validation.
    try std.testing.expectError(error.InvalidSandboxName, ResyncState.init(allocator, ""));
    var long_name: [64]u8 = undefined;
    @memset(&long_name, 'a');
    try std.testing.expectError(error.InvalidSandboxName, ResyncState.init(allocator, &long_name));
}

test "SBX-EVT-001.I3 live blocked advances baselines and reconnect/overflow count only positive deltas" {
    // @test(SBX-EVT-001.I3#ff056c8d)
    const allocator = std.testing.allocator;
    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"id\":\"sbx-1\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = "[]",
        .policy_log_json = "{\"blocked\":[{\"host\":\"a.example.com\",\"count\":10},{\"host\":\"b.example.com\",\"count\":4}]}",
    });
    var state = try ResyncState.init(allocator, "claude-demo");
    defer state.deinit();

    try applyResyncSync(allocator, fake.asBackend(), &state, .startup);
    try std.testing.expectEqual(@as(u64, 0), state.summary().unread_count);

    // Two live blocks for a.example.com advance baseline 10 -> 12 and unread 0 -> 2.
    try state.applyLiveBlocked("a.example.com");
    try state.applyLiveBlocked("a.example.com");
    try std.testing.expectEqual(@as(u64, 12), state.baselineForHost("a.example.com"));
    try std.testing.expectEqual(@as(u64, 2), state.summary().unread_count);

    // Daemon log now has a.example.com=15 (delta 3 above advanced baseline 12), c.example.com=5 (new, delta 5),
    // and b.example.com removed (count dropped -> negative delta ignored, baseline reset).
    fake.fixtures.policy_log_json = "{\"blocked\":[{\"host\":\"a.example.com\",\"count\":15},{\"host\":\"c.example.com\",\"count\":5}]}";
    try applyResyncSync(allocator, fake.asBackend(), &state, .reconnect);
    try std.testing.expectEqual(@as(u64, 2 + 3 + 5), state.summary().unread_count);
    try std.testing.expectEqual(@as(u64, 15), state.baselineForHost("a.example.com"));
    try std.testing.expectEqual(@as(u64, 0), state.baselineForHost("b.example.com"));

    // Immediate overflow resync with unchanged log adds zero deltas (no double count of live events).
    try applyResyncSync(allocator, fake.asBackend(), &state, .overflow);
    try std.testing.expectEqual(@as(u64, 10), state.summary().unread_count);

    // Overflow resync with positive daemon-log growth DOES count positive deltas (and resets baselines).
    fake.fixtures.policy_log_json = "{\"blocked\":[{\"host\":\"a.example.com\",\"count\":19},{\"host\":\"c.example.com\",\"count\":5}]}";
    try applyResyncSync(allocator, fake.asBackend(), &state, .overflow);
    // a.example.com grew 15 -> 19 (+4 above baseline 15) -> unread 10 + 4 = 14.
    try std.testing.expectEqual(@as(u64, 14), state.summary().unread_count);
    try std.testing.expectEqual(@as(u64, 19), state.baselineForHost("a.example.com"));
    // Alerts arriving while dialog open do not increment unread_count, and live blocks still advance baseline.
    // Current baseline for a.example.com is 19; live block advances it to 20.
    state.setDialogOpen(true);
    try std.testing.expectEqual(@as(u64, 0), state.summary().unread_count);
    try state.applyLiveBlocked("a.example.com");
    try std.testing.expectEqual(@as(u64, 20), state.baselineForHost("a.example.com"));
    fake.fixtures.policy_log_json = "{\"blocked\":[{\"host\":\"a.example.com\",\"count\":22}]}";
    try applyResyncSync(allocator, fake.asBackend(), &state, .reconnect); // genuine delta 22-20=2 suppressed by open dialog
    try std.testing.expectEqual(@as(u64, 0), state.summary().unread_count);
    try std.testing.expectEqual(@as(u64, 22), state.baselineForHost("a.example.com"));
    state.setDialogOpen(false);
    try state.applyLiveBlocked("c.example.com");
    try std.testing.expectEqual(@as(u64, 1), state.summary().unread_count);

    // Omitted count in a blocked log entry counts as 1 occurrence in per-host baselines.
    var zero_fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = "[]",
        .policy_log_json = "{\"blocked\":[{\"host\":\"zero.example.com\"}]}",
    });
    var zero_state = try ResyncState.init(allocator, "claude-demo");
    defer zero_state.deinit();
    try applyResyncSync(allocator, zero_fake.asBackend(), &zero_state, .startup);
    try std.testing.expectEqual(@as(u64, 1), zero_state.baselineForHost("zero.example.com"));

    // Sandbox recreation resets baselines and clears stale approvals with zero unread increment.
    fake.fixtures.approvals_json = "[{\"id\":\"apr-9\",\"title\":\"new\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"o1\",\"label\":\"ok\"}]},{\"id\":\"apr-other\",\"title\":\"x\",\"sandbox_name\":\"other-sb\",\"options\":[]}]";
    fake.fixtures.policy_log_json = "{\"blocked\":[{\"host\":\"fresh.example.com\",\"count\":2}]}";

    // Explicit stale-clear before fetch clears approvals immediately.
    var stale_retired = state.resetForRecreation();
    stale_retired.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), state.summary().open_approvals);
    try std.testing.expectEqual(@as(u64, 0), state.baselineForHost("fresh.example.com"));

    try applyResyncSync(allocator, fake.asBackend(), &state, .recreation);
    const after_rec = state.summary();
    try std.testing.expectEqual(@as(u64, 1), after_rec.unread_count); // unchanged by fresh baseline counts
    try std.testing.expectEqual(@as(u64, 2), state.baselineForHost("fresh.example.com"));
    try std.testing.expectEqual(@as(u64, 0), state.baselineForHost("a.example.com"));
    try std.testing.expectEqual(@as(usize, 1), after_rec.open_approvals);
    try std.testing.expectEqualStrings("apr-9", state.approvals_box.items[0].id);
    try std.testing.expectEqual(@as(u64, 0), fake.allow_calls + fake.deny_calls + fake.approval_responses);
}

test "SBX-EVT-001.I3 partial resync failure consumes BackendError and leaves prior snapshot untouched" {
    // @test(SBX-EVT-001.I3#ff056c8d)
    const allocator = std.testing.allocator;
    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = "[{\"id\":\"apr-1\",\"title\":\"t\",\"sandbox_name\":\"claude-demo\",\"options\":[]}]",
        .policy_log_json = "{\"blocked\":[{\"host\":\"a.example.com\",\"count\":2}]}",
    });
    var rec = RecordingBackend{ .fake = &fake, .stderr_on_error = true };
    var state = try ResyncState.init(allocator, "claude-demo");
    defer state.deinit();

    var cause: ?OfflineCause = null;
    var good = try fetchSnapshot(allocator, rec.asBackend(), "claude-demo", &cause);
    defer good.deinit(allocator);
    var retired = state.applySnapshot(.startup, &good);
    retired.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), state.summary().open_approvals);

    // Malformed JSON on policy log after ls and approvals succeeded: snapshot not applied, old state intact.
    fake.fixtures.policy_log_json = "{broken";
    try std.testing.expectError(error.InvalidResponse, fetchSnapshot(allocator, rec.asBackend(), "claude-demo", &cause));
    try std.testing.expectEqual(@as(usize, 1), state.summary().open_approvals);
    try std.testing.expectEqual(@as(usize, 1), state.network_log_box.items.len);
    try std.testing.expectEqualStrings("a.example.com", state.network_log_box.items[0].host);

    // Sandbox missing from ls yields found_in_ls=false without error when all three commands succeed.
    var state2 = try ResyncState.init(allocator, "missing-sb");
    defer state2.deinit();
    fake.fixtures.policy_log_json = "{\"blocked\":[]}";
    try applyResyncSync(allocator, rec.asBackend(), &state2, .startup);
    try std.testing.expect(!state2.found_in_ls);
}

test "SBX-EVT-001.E2 unreachable daemon sets sanitized offline indicator, keeps last known state, and clears on recovery" {
    // @test(SBX-EVT-001.E2#0f84bba9)
    const allocator = std.testing.allocator;
    const ls_json = try readFixture(allocator, "testdata/sbx/json/ls.json");
    defer allocator.free(ls_json);
    const log_json = try readFixture(allocator, "testdata/sbx/json/policy_log.json");
    defer allocator.free(log_json);
    const approvals_json = try readFixture(allocator, "testdata/sbx/json/approval_ls.json");
    defer allocator.free(approvals_json);

    var fake = fake_backend.FakeSbxBackend.init(.{ .ls_json = ls_json, .policy_log_json = log_json, .approvals_json = approvals_json });
    var rec = RecordingBackend{ .fake = &fake };
    var state = try ResyncState.init(allocator, "claude-demo");
    defer state.deinit();

    try applyResyncSync(allocator, rec.asBackend(), &state, .startup);
    try state.applyLiveBlocked("post.example.com");

    const before = state.summary();
    var status_before: [64]u8 = undefined;
    var st_before_copy: [64]u8 = undefined;
    const st_len = state.copyStatus(&status_before).len;
    @memcpy(st_before_copy[0..st_len], status_before[0..st_len]);
    const gen_before = before.resync_generation;

    rec.stderr_on_error = true;
    fake.forced_error_kind = .non_zero_exit;
    var cause: ?OfflineCause = null;
    try std.testing.expectError(error.DaemonUnreachable, fetchSnapshot(allocator, rec.asBackend(), "claude-demo", &cause));
    try std.testing.expect(cause != null);
    state.markOffline(cause.?);

    const during = state.summary();
    try std.testing.expect(during.offline);
    try std.testing.expectEqualStrings("OFFLINE", during.offline_label);
    try std.testing.expectEqual(before.unread_count, during.unread_count);
    try std.testing.expectEqual(before.open_approvals, during.open_approvals);
    try std.testing.expectEqualStrings(st_before_copy[0..st_len], state.copyStatus(&status_before));
    try std.testing.expectEqual(gen_before, during.resync_generation);
    try std.testing.expectEqual(before.total_alerts, during.total_alerts);

    // Offline label and detail pass SEC-DSP-001 sanitization unchanged.
    const clean_label = try security.display.sanitizeUiText(allocator, during.offline_label);
    defer allocator.free(clean_label);
    try std.testing.expectEqualStrings(during.offline_label, clean_label);
    const clean_detail = try security.display.sanitizeUiText(allocator, during.offline_detail);
    defer allocator.free(clean_detail);
    try std.testing.expectEqualStrings(during.offline_detail, clean_detail);

    // Malformed backend response maps to InvalidResponse and keeps offline too.
    fake.forced_error_kind = null;
    fake.fixtures.approvals_json = "{not-json";
    try std.testing.expectError(error.InvalidResponse, fetchSnapshot(allocator, rec.asBackend(), "claude-demo", &cause));
    state.markOffline(cause.?);
    try std.testing.expect(state.summary().offline);

    // Recovery after reconnect clears the offline indicator and refreshes state.
    fake.fixtures.approvals_json = approvals_json;
    fake.fixtures.policy_log_json = "{\"blocked\":[{\"host\":\"new-block.example.com\",\"count\":3}]}";
    rec.stderr_on_error = false;
    try applyResyncSync(allocator, rec.asBackend(), &state, .reconnect);
    const recovered = state.summary();
    try std.testing.expect(!recovered.offline);
    try std.testing.expectEqualStrings("", recovered.offline_label);
    try std.testing.expectEqualStrings("", recovered.offline_detail);
    try std.testing.expect(recovered.unread_count >= before.unread_count); // delta from startup baselines counted above baseline
}

test "SEC-DSP-001 sanitization applies to untrusted sandbox status and offline fields" {
    const allocator = std.testing.allocator;
    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"a\",\"status\":\"run\\u001b[31m\\u001b]2;pwn\\u0007ning\\r\\n\\u202eevil\"}]",
        .approvals_json = "[]",
        .policy_log_json = "{\"blocked\":[]}",
    });
    var state = try ResyncState.init(allocator, "claude-demo");
    defer state.deinit();
    try applyResyncSync(allocator, fake.asBackend(), &state, .startup);
    var buf: [128]u8 = undefined;
    const st = state.copyStatus(&buf);
    for (st) |b| {
        try std.testing.expect(b != 0x1b and b != 0x07 and b != '\r' and b != '\n');
    }
    try std.testing.expect(std.mem.indexOf(u8, st, "evil") != null);
    try std.testing.expect(std.mem.indexOf(u8, st, "\xe2\x80\xae") == null);
}

test "SBX-EVT-001.I6 malformed counter clamps at max u64 and resets per instance" {
    // @test(SBX-EVT-001.I6#f74fb7fb)
    const allocator = std.testing.allocator;
    var state = try ResyncState.init(allocator, "claude-demo");
    defer state.deinit();
    try std.testing.expectEqual(@as(u64, 0), state.summary().malformed_count);

    state.malformed_count = std.math.maxInt(u64) - 2;
    state.recordMalformed();
    state.recordMalformed();
    try std.testing.expectEqual(std.math.maxInt(u64), state.malformed_count);
    state.recordMalformed();
    state.recordMalformed();
    try std.testing.expectEqual(std.math.maxInt(u64), state.malformed_count);

    var fresh = try ResyncState.init(allocator, "claude-demo");
    defer fresh.deinit();
    try std.testing.expectEqual(@as(u64, 0), fresh.malformed_count);
}

test "SBX-EVT-001.I4 bounded exponential backoff helper is bounded and overflow-safe" {
    // @test(SBX-EVT-001.I4#c463c104)
    try std.testing.expectEqual(@as(u64, 100), nextBackoffMs(0, 100, 1000));
    const b1 = nextBackoffMs(100, 100, 1000);
    const b2 = nextBackoffMs(b1, 100, 1000);
    const b3 = nextBackoffMs(b2, 100, 1000);
    try std.testing.expectEqual(@as(u64, 200), b1);
    try std.testing.expectEqual(@as(u64, 400), b2);
    try std.testing.expectEqual(@as(u64, 800), b3);
    try std.testing.expectEqual(@as(u64, 1000), nextBackoffMs(800, 100, 1000));
    try std.testing.expectEqual(@as(u64, 1000), nextBackoffMs(1000, 100, 1000));
    try std.testing.expectEqual(@as(u64, 1000), nextBackoffMs(std.math.maxInt(u64) - 1, 100, 1000));
}

test "SBX-EVT-001.I4 nextBackoffMs property stays bounded, non-decreasing up to cap, and overflow-safe" {
    // @test(SBX-EVT-001.I4#c463c104)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(_: Allocator, rng: std.Random, _: u32) !void {
            const initial = rng.intRangeAtMost(u64, 0, 10_000);
            const max_ms = rng.intRangeAtMost(u64, 0, 20_000);
            const choice = rng.uintLessThan(u8, 4);
            const current: u64 = switch (choice) {
                0 => 0,
                1 => std.math.maxInt(u64) - rng.uintLessThan(u64, 4),
                2 => rng.intRangeAtMost(u64, 0, 50_000),
                else => rng.int(u64),
            };
            const cap = @max(max_ms, @max(initial, 1));
            const out = nextBackoffMs(current, initial, max_ms);
            try std.testing.expect(out >= 1);
            try std.testing.expect(out <= cap);
            if (current == 0) {
                try std.testing.expectEqual(@max(initial, 1), out);
            } else {
                try std.testing.expect(out >= @min(current, cap));
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "SBX-EVT-001.I3 normalizeBaselineHost strips numeric ports and brackets without allocating" {
    // @test(SBX-EVT-001.I3#ff056c8d)
    try std.testing.expectEqualStrings("deb.debian.org", normalizeBaselineHost("deb.debian.org:443"));
    try std.testing.expectEqualStrings("deb.debian.org", normalizeBaselineHost("deb.debian.org"));
    try std.testing.expectEqualStrings("2001:db8::1", normalizeBaselineHost("[2001:db8::1]:443"));
    try std.testing.expectEqualStrings("2001:db8::1", normalizeBaselineHost("[2001:db8::1]"));
    try std.testing.expectEqualStrings("2001:db8::1", normalizeBaselineHost("2001:db8::1"));
    try std.testing.expectEqualStrings("deb.debian.org:foo", normalizeBaselineHost("deb.debian.org:foo"));
    try std.testing.expectEqualStrings("deb.debian.org:", normalizeBaselineHost("deb.debian.org:"));
    try std.testing.expectEqualStrings("", normalizeBaselineHost(""));
    try std.testing.expectEqualStrings("[2001:db8::1]:foo", normalizeBaselineHost("[2001:db8::1]:foo"));
    try std.testing.expectEqualStrings("[]", normalizeBaselineHost("[]"));
    try std.testing.expectEqualStrings("host", normalizeBaselineHost("host:4430"));
    try std.testing.expectEqualStrings("host", normalizeBaselineHost("host:0"));
}

test "SBX-EVT-001.I3 filterActiveApprovals keeps active sandbox only and preserves exact-size ownership" {
    // @test(SBX-EVT-001.I3#ff056c8d)
    const allocator = std.testing.allocator;
    const items = try allocator.alloc(backend.ApprovalRequest, 4);
    items[0] = try allocApproval(allocator, "a1", "first", "claude-demo", &.{ .{ "o1", "Allow" }, .{ "o2", "Deny" } });
    items[1] = try allocApproval(allocator, "a2", "other", "other-sb", &.{.{ "o3", "Allow" }});
    items[2] = try allocApproval(allocator, "a3", "second", "claude-demo", &.{});
    items[3] = try allocApproval(allocator, "a4", "null-sb", null, &.{.{ "o4", "Allow" }});

    const kept = try filterActiveApprovals(allocator, items, "claude-demo");
    defer backend.freeItems(backend.ApprovalRequest, allocator, kept);
    try std.testing.expectEqual(@as(usize, 2), kept.len);
    try std.testing.expectEqualStrings("a1", kept[0].id);
    try std.testing.expectEqual(@as(usize, 2), kept[0].options.len);
    try std.testing.expectEqualStrings("Allow", kept[0].options[0].label);
    try std.testing.expectEqualStrings("a3", kept[1].id);

    // All-foreign non-empty input must free every item and return empty slice without leaks.
    const foreign = try allocator.alloc(backend.ApprovalRequest, 2);
    foreign[0] = try allocApproval(allocator, "f1", "foreign-1", "other-a", &.{.{ "oa", "ok" }});
    foreign[1] = try allocApproval(allocator, "f2", "foreign-2", "other-b", &.{});
    const none_kept = try filterActiveApprovals(allocator, foreign, "claude-demo");
    defer backend.freeItems(backend.ApprovalRequest, allocator, none_kept);
    try std.testing.expectEqual(@as(usize, 0), none_kept.len);
}

test "SBX-EVT-001.I3 allocating resync and state methods pass checkAllAllocationFailures" {
    // @test(SBX-EVT-001.I3#ff056c8d)
    const allocator = std.testing.allocator;

    // Build rich source state/snapshot with std.testing.allocator OUTSIDE failing-allocator closure.
    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = "[{\"id\":\"apr-1\",\"title\":\"Allow net\",\"detail\":\"detail-1\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"o1\",\"label\":\"Once\"},{\"id\":\"o2\",\"label\":\"Persist\"}]},{\"id\":\"apr-2\",\"title\":\"Mount\",\"sandbox_name\":\"claude-demo\",\"created_at\":\"t\",\"options\":[{\"id\":\"o3\",\"label\":\"Yes\"}]},{\"id\":\"apr-x\",\"title\":\"Other\",\"sandbox_name\":\"other-box\",\"options\":[]}]",
        .policy_log_json = "{\"blocked\":[{\"host\":\"a.example.com\",\"count\":4,\"reason\":\"default deny\",\"proxy_type\":\"mitm\",\"sandbox_id\":\"sbx-1\",\"rule\":\"deny\",\"first_seen\":\"f\",\"last_seen\":\"l\"},{\"host\":\"b.example.com\",\"count\":2}],\"allowed\":[{\"host\":\"ok.example.com\",\"count\":9}]}",
    });
    var rich_state = try ResyncState.init(allocator, "claude-demo");
    defer rich_state.deinit();
    try applyResyncSync(allocator, fake.asBackend(), &rich_state, .startup);
    var cause_holder: ?OfflineCause = null;
    var rich_snap = try fetchSnapshot(allocator, fake.asBackend(), "claude-demo", &cause_holder);
    defer rich_snap.deinit(allocator);

    const Impl = struct {
        fn run(a: Allocator, src_state: *const ResyncState, src_snap: *const Snapshot) !void {
            const cloned_approvals = try src_state.cloneApprovals(a);
            defer backend.freeItems(backend.ApprovalRequest, a, cloned_approvals);
            const cloned_log = try src_state.cloneNetworkLog(a);
            defer backend.freeItems(backend.NetworkLogEntry, a, cloned_log);

            var snap_copy = try src_snap.clone(a);
            defer snap_copy.deinit(a);

            // ResyncState init + live baseline insertions allocate via `a` and free via `a`.
            var live_state = try ResyncState.init(a, "claude-demo");
            defer live_state.deinit();
            try live_state.applyLiveBlocked("host-alpha.example.com");
            try live_state.applyLiveBlocked("host-beta.example.com");
            try live_state.applyLiveBlocked("host-alpha.example.com");
            try live_state.applyLiveBlocked(null);

            // filterActiveApprovals with inputs allocated via `a` inside closure.
            const items = try a.alloc(backend.ApprovalRequest, 3);
            var inited: usize = 0;
            var handed_off = false;
            defer if (!handed_off) {
                for (items[0..inited]) |*item| item.deinit(a);
                a.free(items);
            };
            items[0] = try allocApproval(a, "x1", "t1", "claude-demo", &.{.{ "opt-a", "Yes" }});
            inited += 1;
            items[1] = try allocApproval(a, "x2", "t2", "other", &.{});
            inited += 1;
            items[2] = try allocApproval(a, "x3", "t3", "claude-demo", &.{ .{ "opt-b", "No" }, .{ "opt-c", "Maybe" } });
            inited += 1;
            // Ownership transfers to filterActiveApprovals which consumes `items` on all paths.
            handed_off = true;
            const filtered = try filterActiveApprovals(a, items, "claude-demo");
            defer backend.freeItems(backend.ApprovalRequest, a, filtered);
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Impl.run, .{ &rich_state, &rich_snap });
}

test "REVIEW-BUG sandbox ResyncState.init accepts invalid sandbox names" {
    if (ResyncState.init(std.testing.allocator, "a")) |state| {
        var owned = state;
        owned.deinit();
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.InvalidSandboxName, err);
    }
}
