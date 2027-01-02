const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");
const folders = @import("folders");
const yaml_codec = folders.yaml_codec;

/// Explicit error set for sandbox-scoped secret management (`CRT-MGT-001`).
pub const Error = error{
    OutOfMemory,
    InvalidSandbox,
    InvalidService,
    EmptySecret,
    InvalidSecret,
    InvalidCommand,
    CommandLeadingWhitespace,
    CommandShellMetacharacter,
    CommandNotAbsolute,
    CommandNotExecutable,
    CommandInsideWritableMount,
    InvalidRefresh,
    OverwriteConfirmationRequired,
    BackendFailed,
    LocalReadFailed,
    LocalMalformed,
};

/// Options controlling local `sbxenv.yaml` and inherited template lookup.
pub const Options = struct {
    local_path: []const u8 = "./sbxenv.yaml",
    templates_dir: ?[]const u8 = null,
};

/// Side effects reported after a successful backend secret mutation.
pub const MutationOutcome = struct {
    template_still_declares: bool = false,
    local_persistence_failed: bool = false,
};

/// Classification of a sandbox-scoped secret entry.
pub const EntryClass = enum {
    static_service,
    command_service,
    read_only,
};

/// Sandbox-scoped secret manager facade (`CRT-MGT-001`).
/// @implements(CRT-MGT-001#675a0c3d)
/// @implements(CRT-IN-001#0b6b1b00)
/// @implements(CRT-MGT-001.I1#1148288b)
/// @implements(CRT-MGT-001.I2#abbee7bd)
/// @implements(CRT-MGT-001.I3#ba4d87bd)
/// @implements(CRT-MGT-001.I4#5f14e2b9)
/// @implements(CRT-MGT-001.I5#79c2b638)
/// @implements(CRT-MGT-001.I6#619c4b9b)
/// @implements(CRT-MGT-001.I7#27649364)
/// @implements(CRT-MGT-001.I8#606d672a)
/// @implements(CRT-MGT-001.I9#5cd8fce1)
/// @implements(CRT-MGT-001.I10#7d935282)
pub const Manager = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    sandbox_name: []u8,
    local_path: []u8,
    templates_dir: ?[]u8 = null,
    entries: []sandbox.backend.SecretEntry = &.{},
    local_commands: std.ArrayList(yaml_codec.CommandSecret) = .empty,
    last_error_text: ?[]u8 = null,

    const max_file_bytes: usize = 1024 * 1024;

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        sandbox_name: []const u8,
        options: Options,
    ) Error!Manager {
        security.input.validateSandboxName(sandbox_name) catch return error.InvalidSandbox;
        security.input.validateHostPath(options.local_path) catch return error.LocalReadFailed;
        if (options.templates_dir) |tdir| {
            security.input.validateHostPath(tdir) catch return error.LocalReadFailed;
        }
        const owned_sandbox = allocator.dupe(u8, sandbox_name) catch return error.OutOfMemory;
        errdefer allocator.free(owned_sandbox);
        const owned_local = allocator.dupe(u8, options.local_path) catch return error.OutOfMemory;
        errdefer allocator.free(owned_local);
        const owned_templates: ?[]u8 = if (options.templates_dir) |tdir|
            allocator.dupe(u8, tdir) catch return error.OutOfMemory
        else
            null;
        return .{
            .allocator = allocator,
            .io = io,
            .sandbox_name = owned_sandbox,
            .local_path = owned_local,
            .templates_dir = owned_templates,
        };
    }

    pub fn deinit(self: *Manager) void {
        self.freeEntries();
        self.freeLocalCommands();
        if (self.last_error_text) |text| self.allocator.free(text);
        self.allocator.free(self.sandbox_name);
        self.allocator.free(self.local_path);
        if (self.templates_dir) |tdir| self.allocator.free(tdir);
        self.* = undefined;
    }

    fn freeEntries(self: *Manager) void {
        const old = self.entries;
        self.entries = &.{};
        sandbox.backend.freeItems(sandbox.backend.SecretEntry, self.allocator, old);
    }

    fn freeLocalCommands(self: *Manager) void {
        for (self.local_commands.items) |*item| item.deinit(self.allocator);
        self.local_commands.deinit(self.allocator);
        self.local_commands = .empty;
    }

    fn appendCommandsFromDoc(
        self: *Manager,
        dest: *std.ArrayList(yaml_codec.CommandSecret),
        doc: *const yaml_codec.Document,
        shadow: ?*const yaml_codec.Document,
    ) Error!void {
        const loaded = doc.listCommandSecrets(self.allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return,
        };
        var moved: usize = 0;
        defer {
            for (loaded[moved..]) |*item| item.deinit(self.allocator);
            if (loaded.len > 0) self.allocator.free(loaded);
        }
        if (shadow == null) {
            try dest.ensureUnusedCapacity(self.allocator, loaded.len);
        } else {
            var keep: usize = 0;
            for (loaded) |*item| {
                if (!shadow.?.hasSecret(item.service)) keep += 1;
            }
            try dest.ensureUnusedCapacity(self.allocator, keep);
        }
        for (loaded) |*item| {
            if (shadow) |local_doc| {
                if (local_doc.hasSecret(item.service)) {
                    item.deinit(self.allocator);
                    moved += 1;
                    continue;
                }
            }
            dest.appendAssumeCapacity(item.*);
            moved += 1;
        }
    }

    fn reloadLocalCommands(self: *Manager) Error!void {
        self.freeLocalCommands();
        var doc_opt = self.readLocalDoc() catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return,
        };
        defer if (doc_opt) |*doc| doc.deinit(self.allocator);
        var combined: std.ArrayList(yaml_codec.CommandSecret) = .empty;
        errdefer {
            for (combined.items) |*item| item.deinit(self.allocator);
            combined.deinit(self.allocator);
        }
        var template_doc_opt = try self.loadTemplateDoc(if (doc_opt) |*doc| doc else null);
        defer if (template_doc_opt) |*template_doc| template_doc.deinit(self.allocator);
        if (template_doc_opt) |*template_doc| {
            try self.appendCommandsFromDoc(&combined, template_doc, if (doc_opt) |*doc| doc else null);
        }
        if (doc_opt) |*doc| {
            try self.appendCommandsFromDoc(&combined, doc, null);
        }
        self.local_commands = combined;
    }

    fn localCommandIndex(self: *const Manager, service: []const u8) ?usize {
        for (self.local_commands.items, 0..) |*item, idx| {
            if (std.mem.eql(u8, item.service, service)) return idx;
        }
        return null;
    }

    fn removeLocalCommandCache(self: *Manager, service: []const u8) void {
        var idx: usize = 0;
        while (idx < self.local_commands.items.len) {
            if (std.mem.eql(u8, self.local_commands.items[idx].service, service)) {
                var removed = self.local_commands.orderedRemove(idx);
                removed.deinit(self.allocator);
            } else {
                idx += 1;
            }
        }
    }

    fn clearError(self: *Manager) void {
        if (self.last_error_text) |text| self.allocator.free(text);
        self.last_error_text = null;
    }

    fn setErrorText(self: *Manager, text: []const u8) Error!void {
        const clean = security.display.sanitizeUiText(self.allocator, text) catch return error.OutOfMemory;
        if (self.last_error_text) |old| self.allocator.free(old);
        self.last_error_text = clean;
    }

    fn setBackendError(self: *Manager, prefix: []const u8, be: *const sandbox.backend.BackendError) Error!void {
        const stderr = be.sanitizedStderr();
        const raw = if (stderr.len > 0)
            std.fmt.allocPrint(self.allocator, "{s}: {s}: {s}", .{ prefix, be.summary(), stderr }) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(self.allocator, "{s}: {s}", .{ prefix, be.summary() }) catch return error.OutOfMemory;
        defer self.allocator.free(raw);
        try self.setErrorText(raw);
    }

    pub fn sandboxName(self: *const Manager) []const u8 {
        return self.sandbox_name;
    }

    pub fn refreshFromBackend(self: *Manager, backend: sandbox.backend.SbxBackend) Error!void {
        self.clearError();
        try self.reloadLocalCommands();
        switch (backend.listSecrets(self.allocator, self.sandbox_name)) {
            .ok => |items| {
                var matched: usize = 0;
                for (items) |entry| {
                    if (scopeMatches(entry.scope, self.sandbox_name)) matched += 1;
                }
                if (matched == 0) {
                    if (items.len > 0) sandbox.backend.freeItems(sandbox.backend.SecretEntry, self.allocator, items);
                    self.freeEntries();
                    return;
                }
                const filtered = self.allocator.alloc(sandbox.backend.SecretEntry, matched) catch {
                    if (items.len > 0) sandbox.backend.freeItems(sandbox.backend.SecretEntry, self.allocator, items);
                    return error.OutOfMemory;
                };
                var idx: usize = 0;
                for (items) |*entry| {
                    if (scopeMatches(entry.scope, self.sandbox_name)) {
                        filtered[idx] = entry.*;
                        idx += 1;
                    } else {
                        entry.deinit(self.allocator);
                    }
                }
                if (items.len > 0) self.allocator.free(items);
                self.freeEntries();
                self.entries = filtered;
            },
            .err => |be_val| {
                var be = be_val;
                defer be.deinit(self.allocator);
                try self.setBackendError("secret ls failed", &be);
                return error.BackendFailed;
            },
        }
    }

    pub fn count(self: *const Manager) usize {
        return self.entries.len;
    }

    /// Replace the cached sandbox entries with a newly fetched owned slice.
    pub fn replaceEntries(self: *Manager, owned: []sandbox.backend.SecretEntry) void {
        self.freeEntries();
        self.entries = owned;
    }

    pub fn entryAt(self: *const Manager, index: usize) ?*const sandbox.backend.SecretEntry {
        if (index >= self.entries.len) return null;
        return &self.entries[index];
    }

    pub fn hasService(self: *const Manager, service: []const u8) bool {
        for (self.entries) |*entry| {
            if (classify(entry) == .read_only) continue;
            if (std.mem.eql(u8, entry.name, service)) return true;
        }
        return false;
    }

    pub fn scopeMatches(scope: ?[]const u8, sandbox_name: []const u8) bool {
        const value = scope orelse return false;
        if (std.mem.eql(u8, value, "global")) return false;
        if (std.mem.eql(u8, value, sandbox_name)) return true;
        if (std.mem.eql(u8, value, "sandbox")) return true;
        if (std.mem.startsWith(u8, value, "sandbox:")) {
            return std.mem.eql(u8, value["sandbox:".len..], sandbox_name);
        }
        return false;
    }

    pub fn classify(entry: *const sandbox.backend.SecretEntry) EntryClass {
        if (entry.custom) return .read_only;
        if (entry.type_name) |type_name| {
            if (type_name.len > 0 and !std.ascii.eqlIgnoreCase(type_name, "service")) return .read_only;
        }
        if (std.mem.eql(u8, entry.kind, "command")) return .command_service;
        if (entry.source) |source| {
            if (source.len > 0) return .command_service;
        }
        return .static_service;
    }

    fn findLocalCommand(self: *const Manager, service: []const u8) ?*const yaml_codec.CommandSecret {
        const idx = self.localCommandIndex(service) orelse return null;
        return &self.local_commands.items[idx];
    }

    /// Classify a backend entry using both backend metadata and local command
    /// declarations (`sbx secret ls --json` omits command source metadata).
    pub fn entryClass(self: *const Manager, entry: *const sandbox.backend.SecretEntry) EntryClass {
        const base = classify(entry);
        if (base != .static_service) return base;
        if (self.findLocalCommand(entry.name) != null) return .command_service;
        return .static_service;
    }

    /// Resolve the command for a command secret from local sbxenv.yaml or backend metadata.
    pub fn entryCommand(self: *const Manager, entry: *const sandbox.backend.SecretEntry) ?[]const u8 {
        if (self.findLocalCommand(entry.name)) |item| return item.command;
        if (entry.source) |source| {
            if (source.len > 0) return source;
        }
        return null;
    }

    /// Resolve the refresh policy for a command secret from local sbxenv.yaml or backend metadata.
    pub fn entryRefresh(self: *const Manager, entry: *const sandbox.backend.SecretEntry) ?[]const u8 {
        if (self.findLocalCommand(entry.name)) |item| {
            if (item.refresh) |refresh| {
                if (refresh.len > 0) return refresh;
            }
        }
        if (entry.refresh) |refresh| {
            if (refresh.len > 0) return refresh;
        }
        return null;
    }

    pub fn resolveRefreshPolicy(input: []const u8) Error![]const u8 {
        if (input.len == 0) return "55m";
        if (std.mem.eql(u8, input, "on-demand")) return "on-demand";
        if (input.len < 2) return error.InvalidRefresh;
        const unit = input[input.len - 1];
        if (unit != 's' and unit != 'm' and unit != 'h') return error.InvalidRefresh;
        const digits = input[0 .. input.len - 1];
        if (digits.len == 0 or digits[0] < '1' or digits[0] > '9') return error.InvalidRefresh;
        for (digits) |c| {
            if (c < '0' or c > '9') return error.InvalidRefresh;
        }
        return input;
    }

    fn isAsciiWhitespace(ch: u8) bool {
        return ch == ' ' or ch == '\t' or ch == '\n' or ch == '\r' or ch == 0x0B or ch == 0x0C;
    }

    fn containsShellMetacharacter(command: []const u8) bool {
        return std.mem.indexOfAny(u8, command, ";|&$`<>()") != null or
            std.mem.indexOfAny(u8, command, "\r\n") != null;
    }

    /// @implements(SEC-INP-001.I5#b3a602aa)
    /// @implements(CRT-MGT-001.I6#619c4b9b)
    pub fn validateCommand(self: *const Manager, command: []const u8) Error!void {
        if (command.len == 0) return error.InvalidCommand;
        if (isAsciiWhitespace(command[0])) return error.CommandLeadingWhitespace;
        security.input.validateHostPath(command) catch return error.InvalidCommand;
        if (containsShellMetacharacter(command)) return error.CommandShellMetacharacter;

        var token_end: usize = command.len;
        for (command, 0..) |ch, idx| {
            if (isAsciiWhitespace(ch)) {
                token_end = idx;
                break;
            }
        }
        const token = command[0..token_end];
        if (token.len == 0) return error.InvalidCommand;
        if (token[0] != '/') return error.CommandNotAbsolute;
        security.input.validateExecutable(token) catch return error.InvalidCommand;

        const declared_norm = std.fs.path.resolveAlloc(self.allocator, &.{token}) catch return error.OutOfMemory;
        defer self.allocator.free(declared_norm);

        var real_buf: [std.fs.max_path_bytes]u8 = undefined;
        const real_len = std.Io.Dir.realPathFileAbsolute(self.io, token, &real_buf) catch return error.CommandNotExecutable;
        const real_path = real_buf[0..real_len];
        const stat = std.Io.Dir.cwd().statFile(self.io, real_path, .{}) catch return error.CommandNotExecutable;
        if (stat.kind != .file) return error.CommandNotExecutable;
        if ((stat.permissions.toMode() & 0o111) == 0) return error.CommandNotExecutable;

        var real_z_buf: [std.fs.max_path_bytes + 1]u8 = undefined;
        if (real_len >= real_z_buf.len) return error.CommandNotExecutable;
        @memcpy(real_z_buf[0..real_len], real_path);
        real_z_buf[real_len] = 0;
        if (std.c.access(real_z_buf[0..real_len :0].ptr, std.posix.X_OK) != 0) {
            return error.CommandNotExecutable;
        }

        try self.checkOutsideWritableMounts(token, declared_norm, real_path);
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

    fn checkMountPath(
        self: *const Manager,
        mount_path: []const u8,
        local_base: []const u8,
        candidates: []const []const u8,
    ) Error!void {
        const mount_abs = if (std.fs.path.isAbsolute(mount_path))
            std.fs.path.resolveAlloc(self.allocator, &.{mount_path}) catch return error.OutOfMemory
        else
            std.fs.path.resolveAlloc(self.allocator, &.{ local_base, mount_path }) catch return error.OutOfMemory;
        defer self.allocator.free(mount_abs);

        for (candidates) |candidate| {
            if (pathWithin(candidate, mount_abs)) return error.CommandInsideWritableMount;
        }
        var real_buf: [std.fs.max_path_bytes]u8 = undefined;
        const real_len = std.Io.Dir.realPathFileAbsolute(self.io, mount_abs, &real_buf) catch 0;
        if (real_len > 0) {
            const mount_real = real_buf[0..real_len];
            for (candidates) |candidate| {
                if (pathWithin(candidate, mount_real)) return error.CommandInsideWritableMount;
            }
        }
    }

    fn resolveDirReal(self: *const Manager, dir: []const u8, buf: *[std.fs.max_path_bytes]u8) ?[]const u8 {
        if (dir.len == 0) return null;
        const len = if (std.fs.path.isAbsolute(dir))
            std.Io.Dir.realPathFileAbsolute(self.io, dir, buf) catch return null
        else
            std.Io.Dir.cwd().realPathFile(self.io, dir, buf) catch return null;
        if (len == 0) return null;
        return buf[0..len];
    }

    fn checkOutsideWritableMounts(self: *const Manager, declared_exec: []const u8, declared_exec_norm: []const u8, real_exec: []const u8) Error!void {
        var snapshot = (folders.store.Store{}).readMerged(
            self.io,
            self.allocator,
            self.local_path,
            self.templates_dir,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.MalformedEnvironment => return error.LocalMalformed,
            else => return error.LocalReadFailed,
        };
        defer snapshot.deinit(self.allocator);

        var cwd_buf: [std.fs.max_path_bytes]u8 = undefined;
        const cwd_len = std.Io.Dir.cwd().realPath(self.io, &cwd_buf) catch 0;
        const cwd_real = if (cwd_len > 0) cwd_buf[0..cwd_len] else "/";

        const local_dir = std.fs.path.dirname(self.local_path) orelse ".";
        const local_base = if (std.fs.path.isAbsolute(local_dir))
            std.fs.path.resolveAlloc(self.allocator, &.{local_dir}) catch return error.OutOfMemory
        else
            std.fs.path.resolveAlloc(self.allocator, &.{ cwd_real, local_dir }) catch return error.OutOfMemory;
        defer self.allocator.free(local_base);

        var parent_raw_buf: [std.fs.max_path_bytes]u8 = undefined;
        var parent_norm_buf: [std.fs.max_path_bytes]u8 = undefined;
        const parent_raw: ?[]const u8 = if (std.fs.path.dirname(declared_exec)) |dir|
            self.resolveDirReal(dir, &parent_raw_buf)
        else
            null;
        const parent_norm: ?[]const u8 = self.resolveDirReal(std.fs.path.dirname(declared_exec_norm) orelse "", &parent_norm_buf);

        var candidates_buf: [5][]const u8 = undefined;
        var candidate_count: usize = 0;
        candidates_buf[candidate_count] = declared_exec;
        candidate_count += 1;
        candidates_buf[candidate_count] = declared_exec_norm;
        candidate_count += 1;
        candidates_buf[candidate_count] = real_exec;
        candidate_count += 1;
        if (parent_raw) |path| {
            candidates_buf[candidate_count] = path;
            candidate_count += 1;
        }
        if (parent_norm) |path| {
            candidates_buf[candidate_count] = path;
            candidate_count += 1;
        }
        const candidates = candidates_buf[0..candidate_count];

        if (snapshot.primary_workspace) |workspace| {
            try self.checkMountPath(workspace, local_base, candidates);
        } else {
            try self.checkMountPath(".", local_base, candidates);
        }
        for (snapshot.additional_workspaces) |mount| {
            if (mount.read_only) continue;
            try self.checkMountPath(mount.path, local_base, candidates);
        }
    }

    /// @implements(SEC-MEM-001.I1#40491d84)
    /// @implements(SEC-MEM-001.S1#fd03acff)
    /// @implements(CRT-MGT-001.I2#abbee7bd)
    /// @implements(CRT-MGT-001.I3#ba4d87bd)
    pub fn setStaticSecret(
        self: *Manager,
        backend: sandbox.backend.SbxBackend,
        service: []const u8,
        secret: *security.secret_buf.DefaultSecretBuffer,
        confirmed_overwrite: bool,
    ) Error!MutationOutcome {
        defer secret.wipe();
        self.clearError();
        security.input.validateServiceName(service) catch return error.InvalidService;
        if (secret.slice().len == 0) return error.EmptySecret;
        const exists = self.hasService(service);
        if (exists and !confirmed_overwrite) return error.OverwriteConfirmationRequired;
        const force = exists and confirmed_overwrite;
        switch (backend.setSecret(self.allocator, service, .{
            .sandbox = self.sandbox_name,
            .force = force,
        }, secret)) {
            .ok => {},
            .err => |be_val| {
                var be = be_val;
                defer be.deinit(self.allocator);
                try self.setBackendError("secret set failed", &be);
                return error.BackendFailed;
            },
        }
        secret.wipe();
        var outcome = MutationOutcome{};
        try self.applyLocalSecretRemoval(service, &outcome);
        if (!outcome.local_persistence_failed) self.removeLocalCommandCache(service);
        return outcome;
    }

    pub fn setCommandSecret(
        self: *Manager,
        backend: sandbox.backend.SbxBackend,
        service: []const u8,
        command: []const u8,
        refresh_input: []const u8,
        confirmed_overwrite: bool,
    ) Error!MutationOutcome {
        self.clearError();
        security.input.validateServiceName(service) catch return error.InvalidService;
        try self.validateCommand(command);
        const refresh = try resolveRefreshPolicy(refresh_input);
        const exists = self.hasService(service);
        if (exists and !confirmed_overwrite) return error.OverwriteConfirmationRequired;
        const force = exists and confirmed_overwrite;
        // Prepare cache replacement before any side effect so OOM cannot occur
        // after the backend/local mutation has already committed.
        const service_copy = self.allocator.dupe(u8, service) catch return error.OutOfMemory;
        errdefer self.allocator.free(service_copy);
        const command_copy = self.allocator.dupe(u8, command) catch return error.OutOfMemory;
        errdefer self.allocator.free(command_copy);
        const refresh_copy: ?[]u8 = if (refresh.len > 0)
            self.allocator.dupe(u8, refresh) catch return error.OutOfMemory
        else
            null;
        errdefer if (refresh_copy) |r| self.allocator.free(r);
        const existing_idx = self.localCommandIndex(service);
        if (existing_idx == null) self.local_commands.ensureUnusedCapacity(self.allocator, 1) catch return error.OutOfMemory;
        switch (backend.setSecret(self.allocator, service, .{
            .sandbox = self.sandbox_name,
            .force = force,
            .command = command,
            .refresh = refresh,
        }, null)) {
            .ok => {},
            .err => |be_val| {
                var be = be_val;
                defer be.deinit(self.allocator);
                try self.setBackendError("secret set failed", &be);
                return error.BackendFailed;
            },
        }
        var outcome = MutationOutcome{};
        try self.applyLocalCommandSecret(service, command, refresh, &outcome);
        if (outcome.local_persistence_failed) {
            self.allocator.free(service_copy);
            self.allocator.free(command_copy);
            if (refresh_copy) |r| self.allocator.free(r);
            return outcome;
        }
        if (existing_idx) |idx| {
            var old = self.local_commands.items[idx];
            self.local_commands.items[idx] = .{
                .service = service_copy,
                .command = command_copy,
                .refresh = refresh_copy,
            };
            old.deinit(self.allocator);
        } else {
            self.local_commands.appendAssumeCapacity(.{
                .service = service_copy,
                .command = command_copy,
                .refresh = refresh_copy,
            });
        }
        return outcome;
    }

    pub fn removeSecret(
        self: *Manager,
        backend: sandbox.backend.SbxBackend,
        service: []const u8,
    ) Error!MutationOutcome {
        self.clearError();
        security.input.validateServiceName(service) catch return error.InvalidService;
        switch (backend.removeSecret(self.allocator, service, self.sandbox_name)) {
            .ok => {},
            .err => |be_val| {
                var be = be_val;
                defer be.deinit(self.allocator);
                try self.setBackendError("secret rm failed", &be);
                return error.BackendFailed;
            },
        }
        var outcome = MutationOutcome{};
        try self.applyLocalSecretRemoval(service, &outcome);
        if (!outcome.local_persistence_failed) self.removeLocalCommandCache(service);
        return outcome;
    }

    fn readLocalDoc(self: *Manager) Error!?yaml_codec.Document {
        const bytes = std.Io.Dir.cwd().readFileAlloc(
            self.io,
            self.local_path,
            self.allocator,
            .limited(max_file_bytes),
        ) catch |err| switch (err) {
            error.FileNotFound => return null,
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.LocalReadFailed,
        };
        defer self.allocator.free(bytes);
        const doc = yaml_codec.Document.parse(self.allocator, bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.LocalMalformed,
        };
        return doc;
    }

    fn loadTemplateDoc(self: *Manager, local_doc: ?*const yaml_codec.Document) Error!?yaml_codec.Document {
        const legacy = if (local_doc) |doc| doc.templateFilename() else null;
        const tpl_name = (folders.sidecar.resolveTemplateFilename(
            self.allocator,
            self.io,
            self.local_path,
            legacy,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        }) orelse return null;
        defer self.allocator.free(tpl_name);
        const tdir = self.templates_dir orelse return null;
        const trimmed = std.mem.trimEnd(u8, tdir, "/");
        const path = if (trimmed.len == 0)
            std.fmt.allocPrint(self.allocator, "/{s}", .{tpl_name}) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ trimmed, tpl_name }) catch return error.OutOfMemory;
        defer self.allocator.free(path);
        const bytes = std.Io.Dir.cwd().readFileAlloc(
            self.io,
            path,
            self.allocator,
            .limited(max_file_bytes),
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        defer self.allocator.free(bytes);
        const doc = yaml_codec.Document.parse(self.allocator, bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        return doc;
    }

    fn templateDeclares(self: *Manager, doc: *const yaml_codec.Document, service: []const u8) bool {
        var tpl_doc = (self.loadTemplateDoc(doc) catch return false) orelse return false;
        defer tpl_doc.deinit(self.allocator);
        return tpl_doc.hasSecret(service);
    }

    fn applyLocalSecretRemoval(self: *Manager, service: []const u8, outcome: *MutationOutcome) Error!void {
        var doc_opt = self.readLocalDoc() catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                outcome.local_persistence_failed = true;
                return;
            },
        };
        defer if (doc_opt) |*doc| doc.deinit(self.allocator);
        if (doc_opt) |*doc| {
            outcome.template_still_declares = self.templateDeclares(doc, service);
            if (!doc.hasSecret(service)) return;
            _ = doc.removeSecret(self.allocator, service) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    outcome.local_persistence_failed = true;
                    return;
                },
            };
            const yaml_bytes = doc.serialize(self.allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    outcome.local_persistence_failed = true;
                    return;
                },
            };
            defer self.allocator.free(yaml_bytes);
            folders.store.atomicWrite(self.io, self.allocator, self.local_path, yaml_bytes, .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    outcome.local_persistence_failed = true;
                    return;
                },
            };
        }
    }

    fn applyLocalCommandSecret(
        self: *Manager,
        service: []const u8,
        command: []const u8,
        refresh: []const u8,
        outcome: *MutationOutcome,
    ) Error!void {
        const doc_opt = self.readLocalDoc() catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                outcome.local_persistence_failed = true;
                return;
            },
        };
        var doc = if (doc_opt) |existing|
            existing
        else
            yaml_codec.Document.initEmpty(self.allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    outcome.local_persistence_failed = true;
                    return;
                },
            };
        defer doc.deinit(self.allocator);
        doc.upsertCommandSecret(self.allocator, service, command, refresh) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                outcome.local_persistence_failed = true;
                return;
            },
        };
        const yaml_bytes = doc.serialize(self.allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                outcome.local_persistence_failed = true;
                return;
            },
        };
        defer self.allocator.free(yaml_bytes);
        folders.store.atomicWrite(self.io, self.allocator, self.local_path, yaml_bytes, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                outcome.local_persistence_failed = true;
                return;
            },
        };
    }

    pub fn lastErrorMessage(self: *const Manager) []const u8 {
        return self.last_error_text orelse "";
    }

    pub fn errorMessage(err: Error) []const u8 {
        return switch (err) {
            error.OutOfMemory => "out of memory",
            error.InvalidSandbox => "invalid sandbox name",
            error.InvalidService => "invalid service name",
            error.EmptySecret => "secret value is empty",
            error.InvalidSecret => "invalid secret value",
            error.InvalidCommand => "invalid command",
            error.CommandLeadingWhitespace => "invalid command: leading whitespace",
            error.CommandShellMetacharacter => "invalid command: shell metacharacter",
            error.CommandNotAbsolute => "invalid command: executable must be an absolute path",
            error.CommandNotExecutable => "invalid command: target is not an executable regular file",
            error.CommandInsideWritableMount => "invalid command: executable lies inside a writable sandbox mount",
            error.InvalidRefresh => "invalid refresh policy",
            error.OverwriteConfirmationRequired => "overwrite confirmation required",
            error.BackendFailed => "sbx secret operation failed",
            error.LocalReadFailed => "failed to read sbxenv.yaml",
            error.LocalMalformed => "sbxenv.yaml is malformed",
        };
    }
};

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

const default_secret_ls = "{\"secrets\":[],\"custom_secrets\":[],\"shadowed_services\":[],\"env_only_count\":0}";

const RecordingBackend = struct {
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

    fn init(allocator: std.mem.Allocator) RecordingBackend {
        return .{ .allocator = allocator };
    }

    fn asBackend(self: *RecordingBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn lastService(self: *const RecordingBackend) []const u8 {
        return self.last_service_buf[0..self.last_service_len];
    }

    fn lastSandbox(self: *const RecordingBackend) []const u8 {
        return self.last_sandbox_buf[0..self.last_sandbox_len];
    }

    fn lastSecret(self: *const RecordingBackend) []const u8 {
        return self.last_secret_buf[0..self.last_secret_len];
    }

    fn lastCommand(self: *const RecordingBackend) []const u8 {
        return self.last_command_buf[0..self.last_command_len];
    }

    fn lastRefresh(self: *const RecordingBackend) []const u8 {
        return self.last_refresh_buf[0..self.last_refresh_len];
    }

    fn copy(dest: []u8, len: *usize, value: []const u8) void {
        const n = @min(dest.len, value.len);
        @memcpy(dest[0..n], value[0..n]);
        len.* = n;
    }

    fn makeError(self: *RecordingBackend) sandbox.backend.BackendError {
        const stderr: ?[]u8 = if (self.error_stderr.len > 0)
            self.allocator.dupe(u8, self.error_stderr) catch null
        else
            null;
        return .{ .kind = .non_zero_exit, .exit_code = 1, .stderr = stderr };
    }

    fn listSecrets(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8) sandbox.backend.Outcome([]sandbox.backend.SecretEntry) {
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
        self.list_calls += 1;
        copy(&self.last_sandbox_buf, &self.last_sandbox_len, sandbox_name);
        if (self.fail) return .{ .err = self.makeError() };
        const items = sandbox.json_parsers.parseSecretLs(allocator, self.secrets_json) catch return .{ .err = .{ .kind = .malformed_json } };
        return .{ .ok = items };
    }

    fn setSecret(ctx: *anyopaque, allocator: std.mem.Allocator, service: []const u8, options: sandbox.backend.SetSecretOptions, secret: ?*security.secret_buf.DefaultSecretBuffer) sandbox.backend.Outcome(void) {
        _ = allocator;
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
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
        const self: *RecordingBackend = @ptrCast(@alignCast(ctx));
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

test "CRT-MGT-001.S1 lists sandbox-scoped secrets from both real v0.54.1 and legacy fixtures" {
    // @test(CRT-MGT-001.S1#0508c691)
    // @test(CRT-MGT-001.I1#1148288b)
    // @test(CRT-MGT-001.I9#5cd8fce1)
    const allocator = std.testing.allocator;

    const real_json = try readFixture(allocator, "testdata/sbx/json/real_v054_secret_ls.json");
    defer allocator.free(real_json);
    var real_backend = RecordingBackend.init(allocator);
    real_backend.secrets_json = real_json;
    var real_mgr = try Manager.init(allocator, std.testing.io, "claude-test-longproject", .{ .local_path = "/nonexistent-sbxenv.yaml" });
    defer real_mgr.deinit();
    try real_mgr.refreshFromBackend(real_backend.asBackend());
    try std.testing.expectEqual(@as(usize, 1), real_backend.list_calls);
    try std.testing.expectEqualStrings("claude-test-longproject", real_backend.lastSandbox());
    try std.testing.expectEqual(@as(usize, 1), real_mgr.count());
    const anthropic = real_mgr.entryAt(0).?;
    try std.testing.expectEqualStrings("anthropic", anthropic.name);
    try std.testing.expectEqual(EntryClass.static_service, Manager.classify(anthropic));
    try std.testing.expect(real_mgr.entryAt(1) == null);

    const legacy_json = try readFixture(allocator, "testdata/sbx/json/secret_ls.json");
    defer allocator.free(legacy_json);
    var legacy_backend = RecordingBackend.init(allocator);
    legacy_backend.secrets_json = legacy_json;
    var legacy_mgr = try Manager.init(allocator, std.testing.io, "claude-demo", .{ .local_path = "/nonexistent-sbxenv.yaml" });
    defer legacy_mgr.deinit();
    try legacy_mgr.refreshFromBackend(legacy_backend.asBackend());
    try std.testing.expectEqual(@as(usize, 2), legacy_mgr.count());
    try std.testing.expectEqualStrings("anthropic", legacy_mgr.entryAt(0).?.name);
    try std.testing.expectEqual(EntryClass.command_service, Manager.classify(legacy_mgr.entryAt(0).?));
    try std.testing.expectEqualStrings("sbx_custom_placeholder", legacy_mgr.entryAt(1).?.name);
    try std.testing.expectEqual(EntryClass.read_only, Manager.classify(legacy_mgr.entryAt(1).?));

    try std.testing.expect(Manager.scopeMatches("claude-demo", "claude-demo"));
    try std.testing.expect(Manager.scopeMatches("sandbox", "claude-demo"));
    try std.testing.expect(Manager.scopeMatches("sandbox:claude-demo", "claude-demo"));
    try std.testing.expect(!Manager.scopeMatches("global", "claude-demo"));
    try std.testing.expect(!Manager.scopeMatches("global", "global"));
    try std.testing.expect(!Manager.scopeMatches("sandbox:other", "claude-demo"));
    try std.testing.expect(!Manager.scopeMatches(null, "claude-demo"));

    // Non-service sandbox entries are read-only metadata, and empty sandbox scope is handled.
    var extra_backend = RecordingBackend.init(allocator);
    extra_backend.secrets_json =
        \\{"secrets":[{"scope":"sandbox:claude-demo","type":"oauth","name":"openai","kind":"static"},{"scope":"sandbox:claude-demo","type":"registry","name":"ghcr.io","kind":"static"},{"scope":"sandbox:claude-demo","type":"service","name":"zebra","secret":"(stored)"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}
    ;
    var extra_mgr = try Manager.init(allocator, std.testing.io, "claude-demo", .{ .local_path = "/nonexistent-sbxenv.yaml" });
    defer extra_mgr.deinit();
    try extra_mgr.refreshFromBackend(extra_backend.asBackend());
    try std.testing.expectEqual(@as(usize, 3), extra_mgr.count());
    try std.testing.expectEqual(EntryClass.read_only, Manager.classify(extra_mgr.entryAt(0).?));
    try std.testing.expectEqual(EntryClass.read_only, Manager.classify(extra_mgr.entryAt(1).?));
    try std.testing.expectEqual(EntryClass.static_service, Manager.classify(extra_mgr.entryAt(2).?));
    try std.testing.expect(!extra_mgr.hasService("openai"));
    try std.testing.expect(extra_mgr.hasService("zebra"));

    var empty_mgr = try Manager.init(allocator, std.testing.io, "other-sandbox", .{ .local_path = "/nonexistent-sbxenv.yaml" });
    defer empty_mgr.deinit();
    try empty_mgr.refreshFromBackend(extra_backend.asBackend());
    try std.testing.expectEqual(@as(usize, 0), empty_mgr.count());
    try std.testing.expect(empty_mgr.entryAt(0) == null);
}

test "CRT-MGT-001.I1 I7 local command declaration identifies real sbx entry without kind/source" {
    // @test(CRT-MGT-001.I1#1148288b)
    // @test(CRT-MGT-001.I7#27649364)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data =
        \\schemaVersion: 1
        \\name: claude-test-longproject
        \\agent: claude
        \\workspace: .
        \\sandboxOptions:
        \\  writableEnvFiles: false
        \\secrets:
        \\  anthropic:
        \\    command: /usr/bin/true token
        \\    refresh: 30m
        \\
        ,
    });
    const real_json = try readFixture(allocator, "testdata/sbx/json/real_v054_secret_ls.json");
    defer allocator.free(real_json);
    var backend = RecordingBackend.init(allocator);
    backend.secrets_json = real_json;
    var mgr = try Manager.init(allocator, std.testing.io, "claude-test-longproject", .{ .local_path = local_path });
    defer mgr.deinit();
    try mgr.refreshFromBackend(backend.asBackend());
    try std.testing.expectEqual(@as(usize, 1), mgr.count());
    const entry = mgr.entryAt(0).?;
    // Raw backend metadata looks static; local declaration supplies command mode.
    try std.testing.expectEqual(EntryClass.static_service, Manager.classify(entry));
    try std.testing.expectEqual(EntryClass.command_service, mgr.entryClass(entry));
    try std.testing.expectEqualStrings("/usr/bin/true token", mgr.entryCommand(entry).?);
    try std.testing.expectEqualStrings("30m", mgr.entryRefresh(entry).?);
    var secret = security.secret_buf.DefaultSecretBuffer.init();
    try secret.set("new-static-value");
    _ = try mgr.setStaticSecret(backend.asBackend(), "anthropic", &secret, true);
    try std.testing.expectEqual(EntryClass.static_service, mgr.entryClass(entry));
    try std.testing.expect(mgr.entryCommand(entry) == null);
}

test "CRT-MGT-001.S2 static secret goes over stdin, wipes buffer, and leaves sbxenv.yaml unchanged" {
    // @test(CRT-MGT-001.S2#1f5c96d0)
    // @test(CRT-MGT-001.I2#abbee7bd)
    // @test(CRT-MGT-001.I3#ba4d87bd)
    // @test(CRT-MGT-001.I9#5cd8fce1)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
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
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);

    var backend = RecordingBackend.init(allocator);
    var mgr = try Manager.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer mgr.deinit();
    try mgr.refreshFromBackend(backend.asBackend());

    var secret = security.secret_buf.DefaultSecretBuffer.init();
    try secret.set("ghp_super_secret_token");
    const outcome = try mgr.setStaticSecret(backend.asBackend(), "github", &secret, false);
    try std.testing.expect(!outcome.local_persistence_failed);
    try std.testing.expectEqual(@as(usize, 1), backend.set_calls);
    try std.testing.expectEqualStrings("github", backend.lastService());
    try std.testing.expectEqualStrings("claude-demo", backend.lastSandbox());
    try std.testing.expect(!backend.last_force);
    try std.testing.expect(backend.had_secret_buffer);
    try std.testing.expectEqualStrings("ghp_super_secret_token", backend.lastSecret());
    try std.testing.expectEqualStrings("", backend.lastCommand());
    try std.testing.expect(secret.isWiped());

    const after = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(65536));
    defer allocator.free(after);
    try std.testing.expectEqualStrings(original, after);
    try std.testing.expect(std.mem.indexOf(u8, after, "ghp_super_secret_token") == null);
}

test "CRT-MGT-001.S3 command secret validates, runs backend with refresh, and persists local declaration" {
    // @test(CRT-MGT-001.S3#811d5913)
    // @test(CRT-MGT-001.I4#5f14e2b9)
    // @test(CRT-MGT-001.I5#79c2b638)
    // @test(CRT-MGT-001.I6#619c4b9b)
    // @test(CRT-MGT-001.I7#27649364)
    // @test(CRT-MGT-001.I9#5cd8fce1)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const workspace = try testAbsPath(&tmp, allocator, "workspace");
    defer allocator.free(workspace);
    try tmp.dir.createDirPath(std.testing.io, "workspace");
    const initial = try std.fmt.allocPrint(
        allocator,
        "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: {s}\nsandboxOptions:\n  writableEnvFiles: false\nsecrets:\n  github:\n    ref: vault://github\n    value: leaked-static\n",
        .{workspace},
    );
    defer allocator.free(initial);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = initial });

    var backend = RecordingBackend.init(allocator);
    var mgr = try Manager.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer mgr.deinit();
    try mgr.refreshFromBackend(backend.asBackend());
    const outcome = try mgr.setCommandSecret(backend.asBackend(), "github", "/usr/bin/true auth token", "30m", false);
    try std.testing.expect(!outcome.local_persistence_failed);
    try std.testing.expectEqual(@as(usize, 1), backend.set_calls);
    try std.testing.expectEqualStrings("github", backend.lastService());
    try std.testing.expectEqualStrings("claude-demo", backend.lastSandbox());
    try std.testing.expectEqualStrings("/usr/bin/true auth token", backend.lastCommand());
    try std.testing.expectEqualStrings("30m", backend.lastRefresh());
    try std.testing.expect(!backend.last_force);
    try std.testing.expect(!backend.had_secret_buffer);

    const after = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(65536));
    defer allocator.free(after);
    try std.testing.expect(std.mem.indexOf(u8, after, "command: /usr/bin/true auth token") != null);
    try std.testing.expect(std.mem.indexOf(u8, after, "refresh: 30m") != null);
    try std.testing.expect(std.mem.indexOf(u8, after, "ref:") == null);
    try std.testing.expect(std.mem.indexOf(u8, after, "leaked-static") == null);
    try std.testing.expect(std.mem.indexOf(u8, after, "writableEnvFiles: false") != null);

    // Omitted/empty refresh defaults to 55m.
    _ = try mgr.setCommandSecret(backend.asBackend(), "openai", "/usr/bin/true", "", false);
    try std.testing.expectEqualStrings("55m", backend.lastRefresh());
}

test "CRT-MGT-001.S4 deletion runs sandbox rm and removes local sbxenv entry" {
    // @test(CRT-MGT-001.S4#0bc3b220)
    // @test(CRT-MGT-001.I8#606d672a)
    // @test(CRT-MGT-001.I9#5cd8fce1)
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
        \\    refresh: 1h
        \\  keep:
        \\    ref: vault://keep
        \\
        ,
    });

    var backend = RecordingBackend.init(allocator);
    var mgr = try Manager.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer mgr.deinit();
    const outcome = try mgr.removeSecret(backend.asBackend(), "openai");
    try std.testing.expect(!outcome.local_persistence_failed);
    try std.testing.expectEqual(@as(usize, 1), backend.remove_calls);
    try std.testing.expectEqualStrings("openai", backend.lastService());
    try std.testing.expectEqualStrings("claude-demo", backend.lastSandbox());

    const after = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(65536));
    defer allocator.free(after);
    try std.testing.expect(std.mem.indexOf(u8, after, "openai:") == null);
    try std.testing.expect(std.mem.indexOf(u8, after, "ref: vault://keep") != null);
}

test "CRT-MGT-001.I7 static overwrite removes stale local entry and warns for inherited template" {
    // @test(CRT-MGT-001.I7#27649364)
    // @test(CRT-MGT-001.I8#606d672a)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.yaml",
        .data =
        \\schemaVersion: 1
        \\name: tpl
        \\agent: claude
        \\workspace: .
        \\secrets:
        \\  github:
        \\    command: /usr/bin/true
        \\
        ,
    });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data =
        \\# perithek-template: team.yaml
        \\schemaVersion: 1
        \\name: demo
        \\agent: claude
        \\workspace: .
        \\secrets:
        \\  github:
        \\    ref: vault://github
        \\
        ,
    });

    var backend = RecordingBackend.init(allocator);
    backend.secrets_json =
        \\{"secrets":[{"scope":"sandbox","type":"service","name":"github","secret":"(stored)"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}
    ;
    var mgr = try Manager.init(allocator, std.testing.io, "claude-demo", .{
        .local_path = local_path,
        .templates_dir = templates_dir,
    });
    defer mgr.deinit();
    try mgr.refreshFromBackend(backend.asBackend());
    try std.testing.expect(mgr.hasService("github"));

    var secret = security.secret_buf.DefaultSecretBuffer.init();
    try secret.set("new-static-value");
    const outcome = try mgr.setStaticSecret(backend.asBackend(), "github", &secret, true);
    try std.testing.expect(outcome.template_still_declares);
    try std.testing.expect(!outcome.local_persistence_failed);
    try std.testing.expect(backend.last_force);
    try std.testing.expect(secret.isWiped());

    const after = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(65536));
    defer allocator.free(after);
    try std.testing.expect(std.mem.startsWith(u8, after, "# perithek-template: team.yaml\n"));
    try std.testing.expect(std.mem.indexOf(u8, after, "github:") == null);
    try std.testing.expect(std.mem.indexOf(u8, after, "vault://github") == null);
    try std.testing.expect(std.mem.indexOf(u8, after, "new-static-value") == null);

    // Deletion also warns when the inherited template still declares the secret.
    const del_outcome = try mgr.removeSecret(backend.asBackend(), "github");
    try std.testing.expect(del_outcome.template_still_declares);
}

test "CRT-MGT-001.I10 overwrite confirmation gates --force with zero backend calls before confirm" {
    // @test(CRT-MGT-001.I10#7d935282)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var backend = RecordingBackend.init(allocator);
    backend.secrets_json =
        \\{"secrets":[{"scope":"sandbox","type":"service","name":"openai","secret":"(stored)"}],"custom_secrets":[],"shadowed_services":[],"env_only_count":0}
    ;
    var mgr = try Manager.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer mgr.deinit();
    try mgr.refreshFromBackend(backend.asBackend());

    var secret = security.secret_buf.DefaultSecretBuffer.init();
    try secret.set("sk-new");
    try std.testing.expectError(error.OverwriteConfirmationRequired, mgr.setStaticSecret(backend.asBackend(), "openai", &secret, false));
    try std.testing.expectEqual(@as(usize, 0), backend.set_calls);
    try std.testing.expect(secret.isWiped());

    try secret.set("sk-new");
    _ = try mgr.setStaticSecret(backend.asBackend(), "openai", &secret, true);
    try std.testing.expectEqual(@as(usize, 1), backend.set_calls);
    try std.testing.expect(backend.last_force);

    try std.testing.expectError(error.OverwriteConfirmationRequired, mgr.setCommandSecret(backend.asBackend(), "openai", "/usr/bin/true", "5m", false));
    try std.testing.expectEqual(@as(usize, 1), backend.set_calls);
    _ = try mgr.setCommandSecret(backend.asBackend(), "openai", "/usr/bin/true", "5m", true);
    try std.testing.expectEqual(@as(usize, 2), backend.set_calls);
    try std.testing.expect(backend.last_force);
}

test "CRT-MGT-001.E1 rejects invalid service, empty secret, refresh, and command inputs without backend calls" {
    // @test(CRT-MGT-001.E1#c123f216)
    // @test(CRT-MGT-001.I4#5f14e2b9)
    // @test(CRT-MGT-001.I6#619c4b9b)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const workspace = try testAbsPath(&tmp, allocator, "workspace");
    defer allocator.free(workspace);
    try tmp.dir.createDirPath(std.testing.io, "workspace");
    const mount_path = try testAbsPath(&tmp, allocator, "workspace/helper");
    defer allocator.free(mount_path);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "workspace/helper", .data = "#!/bin/true\n" });
    try tmp.dir.setFilePermissions(std.testing.io, "workspace/helper", std.Io.File.Permissions.fromMode(0o755), .{ .follow_symlinks = true });
    const non_exec = try testAbsPath(&tmp, allocator, "non_exec");
    defer allocator.free(non_exec);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "non_exec", .data = "plain" });
    const outside_link = try testAbsPath(&tmp, allocator, "outside_link");
    defer allocator.free(outside_link);
    try tmp.dir.symLink(std.testing.io, mount_path, "outside_link", .{});
    const initial = try std.fmt.allocPrint(
        allocator,
        "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: {s}\nsandboxOptions:\n  writableEnvFiles: false\n",
        .{workspace},
    );
    defer allocator.free(initial);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = initial });

    var backend = RecordingBackend.init(allocator);
    var mgr = try Manager.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer mgr.deinit();
    try mgr.refreshFromBackend(backend.asBackend());
    backend.list_calls = 0;

    var secret = security.secret_buf.DefaultSecretBuffer.init();
    try secret.set("value");
    try std.testing.expectError(error.InvalidService, mgr.setStaticSecret(backend.asBackend(), "Bad", &secret, false));
    try std.testing.expect(secret.isWiped());
    try secret.set("value");
    try std.testing.expectError(error.InvalidService, mgr.setStaticSecret(backend.asBackend(), "-bad", &secret, false));
    try std.testing.expect(secret.isWiped());

    var empty = security.secret_buf.DefaultSecretBuffer.init();
    try std.testing.expectError(error.EmptySecret, mgr.setStaticSecret(backend.asBackend(), "github", &empty, false));
    try std.testing.expect(empty.isWiped());

    const bad_refresh = [_][]const u8{ "0m", "00m", "-1m", "1d", "30", "m", "on demand", " 5m", "5m\n", "1.5h" };
    for (bad_refresh) |refresh| {
        try std.testing.expectError(error.InvalidRefresh, Manager.resolveRefreshPolicy(refresh));
        try std.testing.expectError(error.InvalidRefresh, mgr.setCommandSecret(backend.asBackend(), "github", "/usr/bin/true", refresh, false));
    }
    try std.testing.expectEqualStrings("55m", try Manager.resolveRefreshPolicy(""));
    try std.testing.expectEqualStrings("on-demand", try Manager.resolveRefreshPolicy("on-demand"));
    try std.testing.expectEqualStrings("5s", try Manager.resolveRefreshPolicy("5s"));
    try std.testing.expectEqualStrings("30m", try Manager.resolveRefreshPolicy("30m"));
    try std.testing.expectEqualStrings("12h", try Manager.resolveRefreshPolicy("12h"));

    const bad_commands = [_][]const u8{
        "",
        "/usr/bin/true;rm -rf /",
        "/usr/bin/true | cat",
        "/usr/bin/true &",
        "/usr/bin/true $HOME",
        "/usr/bin/true `id`",
        "/usr/bin/true > out",
        "/usr/bin/true < in",
        "/usr/bin/true (x)",
        "/usr/bin/true\nid",
        "/usr/bin/true\rid",
        "/usr/bin/true\x00",
        "/usr/bin/true\x1b[31m",
        "/usr/bin/true\xC2\x80",
        "/usr/bin/bash arg",
        "/usr/bin/true\x07",
    };
    for (bad_commands) |command| {
        if (mgr.setCommandSecret(backend.asBackend(), "github", command, "5m", false)) |_| {
            return error.TestUnexpectedResult;
        } else |err| switch (err) {
            error.InvalidCommand, error.CommandShellMetacharacter => {},
            else => return err,
        }
    }
    try std.testing.expectError(error.CommandLeadingWhitespace, mgr.setCommandSecret(backend.asBackend(), "github", " /usr/bin/true", "5m", false));
    try std.testing.expectError(error.CommandLeadingWhitespace, mgr.setCommandSecret(backend.asBackend(), "github", "\t/usr/bin/true", "5m", false));
    try std.testing.expectError(error.CommandShellMetacharacter, mgr.setCommandSecret(backend.asBackend(), "github", "/usr/bin/true;id", "5m", false));
    try std.testing.expectError(error.CommandNotAbsolute, mgr.setCommandSecret(backend.asBackend(), "github", "bin/true", "5m", false));
    try std.testing.expectError(error.CommandNotExecutable, mgr.setCommandSecret(backend.asBackend(), "github", "/usr/bin/does-not-exist", "5m", false));
    try std.testing.expectError(error.CommandNotExecutable, mgr.setCommandSecret(backend.asBackend(), "github", "/usr/bin", "5m", false));
    try std.testing.expectError(error.CommandNotExecutable, mgr.setCommandSecret(backend.asBackend(), "github", non_exec, "5m", false));
    try std.testing.expectError(error.CommandInsideWritableMount, mgr.setCommandSecret(backend.asBackend(), "github", mount_path, "5m", false));
    try std.testing.expectError(error.CommandInsideWritableMount, mgr.setCommandSecret(backend.asBackend(), "github", outside_link, "5m", false));
    try std.testing.expectEqual(@as(usize, 0), backend.set_calls);
    try std.testing.expectEqual(@as(usize, 0), backend.list_calls);

    // Read-only additional mount does not block an executable inside it.
    const readonly_yaml = try std.fmt.allocPrint(
        allocator,
        "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: /tmp\nadditionalWorkspaces:\n  - path: {s}\n    readOnly: true\n",
        .{workspace},
    );
    defer allocator.free(readonly_yaml);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = readonly_yaml });
    _ = try mgr.setCommandSecret(backend.asBackend(), "github", mount_path, "5m", false);
    try std.testing.expectEqual(@as(usize, 1), backend.set_calls);
}

test "CRT-MGT-001.I6 rejects executables under realpath-resolved mount and allows path-prefix siblings" {
    // @test(CRT-MGT-001.I6#619c4b9b)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "real_ws");
    try tmp.dir.createDirPath(std.testing.io, "real_ws2");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "real_ws/helper", .data = "#!/bin/true\n" });
    try tmp.dir.setFilePermissions(std.testing.io, "real_ws/helper", std.Io.File.Permissions.fromMode(0o755), .{ .follow_symlinks = true });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "real_ws2/helper", .data = "#!/bin/true\n" });
    try tmp.dir.setFilePermissions(std.testing.io, "real_ws2/helper", std.Io.File.Permissions.fromMode(0o755), .{ .follow_symlinks = true });
    const real_ws = try testAbsPath(&tmp, allocator, "real_ws");
    defer allocator.free(real_ws);
    const real_ws2 = try testAbsPath(&tmp, allocator, "real_ws2");
    defer allocator.free(real_ws2);
    const mount_link = try testAbsPath(&tmp, allocator, "mount_link");
    defer allocator.free(mount_link);
    try tmp.dir.symLink(std.testing.io, real_ws, "mount_link", .{});
    const helper_inside = try testAbsPath(&tmp, allocator, "real_ws/helper");
    defer allocator.free(helper_inside);
    const helper_sibling = try testAbsPath(&tmp, allocator, "real_ws2/helper");
    defer allocator.free(helper_sibling);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);

    const yaml = try std.fmt.allocPrint(
        allocator,
        "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: /tmp\nadditionalWorkspaces:\n  - path: {s}\n",
        .{mount_link},
    );
    defer allocator.free(yaml);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = yaml });

    var mgr = try Manager.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer mgr.deinit();
    try std.testing.expectError(error.CommandInsideWritableMount, mgr.validateCommand(helper_inside));
    try mgr.validateCommand(helper_sibling);
}

test "CRT-MGT-001.I6 rejects lexical, dot-dot, and symlinked-parent executable bypasses" {
    // @test(CRT-MGT-001.I6#619c4b9b)
    // @test(CRT-MGT-001.E1#c123f216)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "ws/sub");
    try tmp.dir.createDirPath(std.testing.io, "other");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "other/tool", .data = "#!/bin/true\n" });
    try tmp.dir.setFilePermissions(std.testing.io, "other/tool", std.Io.File.Permissions.fromMode(0o755), .{ .follow_symlinks = true });
    try tmp.dir.symLink(std.testing.io, "/usr/bin/true", "ws/evil", .{});
    const root = try testAbsPath(&tmp, allocator, "");
    defer allocator.free(root);
    const ws = try testAbsPath(&tmp, allocator, "ws");
    defer allocator.free(ws);
    try tmp.dir.symLink(std.testing.io, ws, "link_to_ws", .{});
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const yaml = try std.fmt.allocPrint(allocator, "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: {s}\n", .{ws});
    defer allocator.free(yaml);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = yaml });

    var mgr = try Manager.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer mgr.deinit();

    const double_slash = try std.fmt.allocPrint(allocator, "{s}//ws/evil", .{root});
    defer allocator.free(double_slash);
    const dot_segment = try std.fmt.allocPrint(allocator, "{s}/ws/./evil", .{root});
    defer allocator.free(dot_segment);
    const dot_dot = try std.fmt.allocPrint(allocator, "{s}/other/../ws/evil", .{root});
    defer allocator.free(dot_dot);
    const symlinked_parent = try std.fmt.allocPrint(allocator, "{s}/link_to_ws/evil", .{root});
    defer allocator.free(symlinked_parent);
    const traverse_out = try std.fmt.allocPrint(allocator, "{s}/sub/../../other/tool", .{ws});
    defer allocator.free(traverse_out);

    const variants = [_][]const u8{ double_slash, dot_segment, dot_dot, symlinked_parent, traverse_out };
    for (variants) |variant| {
        try std.testing.expectError(error.CommandInsideWritableMount, mgr.validateCommand(variant));
    }
}

test "CRT-MGT-001.I6 resolves relative workspace and additional mounts from local_path directory" {
    // @test(CRT-MGT-001.I6#619c4b9b)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "evil", .data = "#!/bin/true\n" });
    try tmp.dir.setFilePermissions(std.testing.io, "evil", std.Io.File.Permissions.fromMode(0o755), .{ .follow_symlinks = true });
    try tmp.dir.createDirPath(std.testing.io, "extra");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "extra/tool", .data = "#!/bin/true\n" });
    try tmp.dir.setFilePermissions(std.testing.io, "extra/tool", std.Io.File.Permissions.fromMode(0o755), .{ .follow_symlinks = true });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const evil = try testAbsPath(&tmp, allocator, "evil");
    defer allocator.free(evil);
    const extra_tool = try testAbsPath(&tmp, allocator, "extra/tool");
    defer allocator.free(extra_tool);

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data =
        \\schemaVersion: 1
        \\name: demo
        \\agent: claude
        \\workspace: .
        \\
        ,
    });
    var mgr = try Manager.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer mgr.deinit();
    try std.testing.expectError(error.CommandInsideWritableMount, mgr.validateCommand(evil));

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data =
        \\schemaVersion: 1
        \\name: demo
        \\agent: claude
        \\workspace: /tmp
        \\additionalWorkspaces:
        \\  - path: extra
        \\
        ,
    });
    try std.testing.expectError(error.CommandInsideWritableMount, mgr.validateCommand(extra_tool));
    try mgr.validateCommand("/usr/bin/true");
}

test "CRT-MGT-001.I6 missing local_path still checks default workspace relative to CWD" {
    // @test(CRT-MGT-001.I6#619c4b9b)
    // @test(CRT-MGT-001.E1#c123f216)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "inside", .data = "#!/bin/true\n" });
    try tmp.dir.setFilePermissions(std.testing.io, "inside", std.Io.File.Permissions.fromMode(0o755), .{ .follow_symlinks = true });
    const inside = try testAbsPath(&tmp, allocator, "inside");
    defer allocator.free(inside);

    // No directory component means the fallback base directory is CWD, and the
    // temporary test directory lives under CWD (.zig-cache/tmp).
    var mgr = try Manager.init(allocator, std.testing.io, "claude-demo", .{ .local_path = "nonexistent-s06-sbxenv.yaml" });
    defer mgr.deinit();
    try std.testing.expectError(error.CommandInsideWritableMount, mgr.validateCommand(inside));
}

test "CRT-MGT-001.E3 malformed local sbxenv leaves file intact and reports persistence warning" {
    // @test(CRT-MGT-001.E3#596e6f86)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const malformed = "secrets:\n  api:\n    value: [unclosed\n";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = malformed });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var backend = RecordingBackend.init(allocator);
    var mgr = try Manager.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer mgr.deinit();
    var secret = security.secret_buf.DefaultSecretBuffer.init();
    try secret.set("token");
    const outcome = try mgr.setStaticSecret(backend.asBackend(), "github", &secret, false);
    try std.testing.expect(outcome.local_persistence_failed);
    try std.testing.expectEqual(@as(usize, 1), backend.set_calls);
    try std.testing.expect(secret.isWiped());
    const after = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(65536));
    defer allocator.free(after);
    try std.testing.expectEqualStrings(malformed, after);
}

test "CRT-MGT-001.E2 backend failure wipes secret, leaves local sbxenv unchanged, and sanitizes errors" {
    // @test(CRT-MGT-001.E2#1d64364d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const original =
        \\schemaVersion: 1
        \\name: demo
        \\agent: claude
        \\workspace: .
        \\secrets:
        \\  openai:
        \\    ref: vault://openai
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);

    var backend = RecordingBackend.init(allocator);
    backend.fail = true;
    backend.error_stderr = "boom \x1b[31mred\x07 \u{202E}hijack";
    var mgr = try Manager.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer mgr.deinit();

    var secret = security.secret_buf.DefaultSecretBuffer.init();
    try secret.set("sk-must-not-leak");
    try std.testing.expectError(error.BackendFailed, mgr.setStaticSecret(backend.asBackend(), "openai", &secret, true));
    try std.testing.expect(secret.isWiped());
    try std.testing.expectEqual(@as(usize, 1), backend.set_calls);
    try std.testing.expect(std.mem.indexOf(u8, mgr.lastErrorMessage(), "sk-must-not-leak") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, mgr.lastErrorMessage(), 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, mgr.lastErrorMessage(), 0x07) == null);
    try std.testing.expect(std.mem.indexOf(u8, mgr.lastErrorMessage(), "\u{202E}") == null);

    try std.testing.expectError(error.BackendFailed, mgr.setCommandSecret(backend.asBackend(), "openai", "/usr/bin/true", "5m", true));
    try std.testing.expectError(error.BackendFailed, mgr.removeSecret(backend.asBackend(), "openai"));

    const after = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(65536));
    defer allocator.free(after);
    try std.testing.expectEqualStrings(original, after);
}

test "CRT-MGT-001.E3 local persistence failure keeps previous file and reports warning outcome" {
    // @test(CRT-MGT-001.E3#596e6f86)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "missing_parent_holder");
    const local_path = try testAbsPath(&tmp, allocator, "missing_parent/sbxenv.yaml");
    defer allocator.free(local_path);

    var backend = RecordingBackend.init(allocator);
    var mgr = try Manager.init(allocator, std.testing.io, "claude-demo", .{ .local_path = local_path });
    defer mgr.deinit();
    const outcome = try mgr.setCommandSecret(backend.asBackend(), "github", "/usr/bin/true", "5m", false);
    try std.testing.expect(outcome.local_persistence_failed);
    try std.testing.expectEqual(@as(usize, 1), backend.set_calls);

    // For a static mutation, an unreadable local path also yields a warning, not an error.
    const dir_path = try testAbsPath(&tmp, allocator, "");
    defer allocator.free(dir_path);
    var dir_mgr = try Manager.init(allocator, std.testing.io, "claude-demo", .{ .local_path = dir_path });
    defer dir_mgr.deinit();
    var secret = security.secret_buf.DefaultSecretBuffer.init();
    try secret.set("token");
    const static_outcome = try dir_mgr.setStaticSecret(backend.asBackend(), "github", &secret, false);
    try std.testing.expect(static_outcome.local_persistence_failed);
}

test "CRT-MGT-001.I6 property: randomized shell metacharacters and leading whitespace are rejected" {
    // @property(CRT-MGT-001.I6#619c4b9b)
    // @test(CRT-MGT-001.I6#619c4b9b)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const metachars = ";|&$`<>()";
            const base = "/usr/bin/true ";
            const count = rng.intRangeAtMost(usize, 1, 6);
            var buf: [128]u8 = undefined;
            var len: usize = 0;
            @memcpy(buf[len..][0..base.len], base);
            len += base.len;
            for (0..count) |_| {
                if (rng.uintLessThan(u8, 4) == 0) {
                    const ws = [_]u8{ ' ', '\t' };
                    buf[len] = ws[rng.uintLessThan(usize, ws.len)];
                    len += 1;
                } else {
                    buf[len] = metachars[rng.uintLessThan(usize, metachars.len)];
                    len += 1;
                }
            }
            // Ensure at least one shell metacharacter is present in the random suffix.
            const first_meta = base.len + rng.uintLessThan(usize, count);
            buf[first_meta] = metachars[rng.uintLessThan(usize, metachars.len)];
            const command = buf[0..len];
            const leading = rng.boolean();
            var mgr = try Manager.init(allocator, std.testing.io, "claude-demo", .{ .local_path = "/nonexistent-sbxenv.yaml" });
            defer mgr.deinit();
            if (leading) {
                var prefixed: [129]u8 = undefined;
                prefixed[0] = ' ';
                @memcpy(prefixed[1 .. 1 + command.len], command);
                try std.testing.expectError(error.CommandLeadingWhitespace, mgr.validateCommand(prefixed[0 .. 1 + command.len]));
            } else {
                if (mgr.validateCommand(command)) |_| {
                    return error.ExpectedRejection;
                } else |err| switch (err) {
                    error.CommandShellMetacharacter, error.InvalidCommand => {},
                    else => return err,
                }
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "CRT-MGT-001.I4 property: refresh policy accepts only on-demand or positive [1-9][0-9]*[smh]" {
    // @property(CRT-MGT-001.I4#5f14e2b9)
    // @test(CRT-MGT-001.I4#5f14e2b9)
    const testutil = @import("testutil");
    const Runner = struct {
        fn referenceValid(input: []const u8) bool {
            if (input.len == 0) return true; // omitted defaults to 55m
            if (std.mem.eql(u8, input, "on-demand")) return true;
            if (input.len < 2) return false;
            const unit = input[input.len - 1];
            if (unit != 's' and unit != 'm' and unit != 'h') return false;
            const digits = input[0 .. input.len - 1];
            if (digits.len == 0 or digits[0] < '1' or digits[0] > '9') return false;
            for (digits) |c| {
                if (c < '0' or c > '9') return false;
            }
            return true;
        }

        fn check(allocator: std.mem.Allocator, rng: std.Random, iter: u32) !void {
            var buf: [64]u8 = undefined;
            var input: []const u8 = undefined;
            if (iter % 5 == 0) {
                const n = rng.intRangeAtMost(usize, 1, 8);
                var len: usize = 0;
                const first = rng.intRangeAtMost(u8, '1', '9');
                buf[len] = first;
                len += 1;
                for (1..n) |_| {
                    buf[len] = rng.intRangeAtMost(u8, '0', '9');
                    len += 1;
                }
                const units = "smh";
                buf[len] = units[rng.uintLessThan(usize, units.len)];
                len += 1;
                input = buf[0..len];
            } else if (iter % 7 == 0) {
                input = "on-demand";
            } else {
                const sample = try testutil.randomAdversarialString(allocator, rng, 3);
                defer allocator.free(sample);
                const n = @min(sample.len, buf.len);
                @memcpy(buf[0..n], sample[0..n]);
                input = buf[0..n];
            }
            const expected = referenceValid(input);
            const result = Manager.resolveRefreshPolicy(input);
            if (expected) {
                const policy = try result;
                if (input.len == 0) {
                    try std.testing.expectEqualStrings("55m", policy);
                } else {
                    try std.testing.expectEqualStrings(input, policy);
                }
            } else {
                try std.testing.expectError(error.InvalidRefresh, result);
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "CRT-MGT-001 OOM: manager operations clean up on allocation failure" {
    // @test(CRT-MGT-001.I7#27649364)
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
        \\  api:
        \\    ref: vault://api
        \\
        ,
    });
    const Runner = struct {
        fn run(alloc: std.mem.Allocator, path: []const u8) !void {
            var backend = RecordingBackend.init(alloc);
            var mgr = try Manager.init(alloc, std.testing.io, "claude-demo", .{ .local_path = path });
            defer mgr.deinit();
            try mgr.refreshFromBackend(backend.asBackend());
            _ = try mgr.setCommandSecret(backend.asBackend(), "api", "/usr/bin/true", "1h", false);
            var secret = security.secret_buf.DefaultSecretBuffer.init();
            try secret.set("token");
            _ = try mgr.setStaticSecret(backend.asBackend(), "api", &secret, true);
            _ = try mgr.removeSecret(backend.asBackend(), "api");
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Runner.run, .{local_path});
}

test "REVIEW-BUG secrets templateDeclares ignores sidecar .perithek.yaml template links" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.yaml",
        .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\nsecrets:\n  github:\n    command: /usr/bin/true\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\nsecrets:\n  github:\n    ref: vault://github\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".perithek.yaml",
        .data = "schemaVersion: \"1\"\ntemplate: \"team.yaml\"\n",
    });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    var backend = RecordingBackend.init(allocator);
    var mgr = try Manager.init(allocator, std.testing.io, "demo", .{
        .local_path = local_path,
        .templates_dir = templates_dir,
    });
    defer mgr.deinit();
    var secret = security.secret_buf.DefaultSecretBuffer.init();
    try secret.set("replacement-value");
    const outcome = try mgr.setStaticSecret(backend.asBackend(), "github", &secret, true);
    try std.testing.expect(outcome.template_still_declares);
}

test "REVIEW-BUG secrets entryClass ignores template-declared command secrets" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.yaml",
        .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\nsecrets:\n  anthropic:\n    command: /usr/bin/true token\n    refresh: 30m\n",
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
    var backend = RecordingBackend.init(allocator);
    backend.secrets_json = "{\"secrets\":[{\"scope\":\"demo\",\"type\":\"service\",\"name\":\"anthropic\",\"secret\":\"(stored)\"}],\"custom_secrets\":[],\"shadowed_services\":[],\"env_only_count\":0}";
    var mgr = try Manager.init(allocator, std.testing.io, "demo", .{
        .local_path = local_path,
        .templates_dir = templates_dir,
    });
    defer mgr.deinit();
    try mgr.refreshFromBackend(backend.asBackend());
    const entry = mgr.entryAt(0) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(EntryClass.command_service, mgr.entryClass(entry));
    try std.testing.expectEqualStrings("/usr/bin/true token", mgr.entryCommand(entry) orelse return error.TestUnexpectedResult);
}
