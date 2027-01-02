const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");

/// Explicit error set for the shared skills store manager (`SKL-MGT-001`).
pub const Error = error{
    OutOfMemory,
    InvalidLocalPath,
    InvalidSkillName,
    InvalidRepository,
    InvalidFilter,
    BackendFailed,
};

/// `sandboxOptions.skills` mode from merged `sbxenv.yaml`.
pub const SkillsMode = enum {
    off,
    readonly,
    readwrite,

    pub fn label(self: SkillsMode) []const u8 {
        return switch (self) {
            .off => "off",
            .readonly => "readonly",
            .readwrite => "readwrite",
        };
    }

    pub fn parse(text: []const u8) ?SkillsMode {
        if (std.mem.eql(u8, text, "off")) return .off;
        if (std.mem.eql(u8, text, "readonly")) return .readonly;
        if (std.mem.eql(u8, text, "readwrite")) return .readwrite;
        return null;
    }
};

/// Options controlling merged `sbxenv.yaml` mode lookup.
pub const Options = struct {
    local_path: []const u8 = "./sbxenv.yaml",
    templates_dir: ?[]const u8 = null,
};

const SkillsModeLookup = struct {
    present: bool = false,
    mode: ?SkillsMode = null,
};

const YamlKeyValue = struct {
    key: []const u8,
    value: []const u8,
};

fn stripUtf8Bom(content: []const u8) []const u8 {
    if (std.mem.startsWith(u8, content, "\xEF\xBB\xBF")) return content[3..];
    return content;
}

fn stripQuotes(value: []const u8) []const u8 {
    if (value.len >= 2 and ((value[0] == '"' and value[value.len - 1] == '"') or
        (value[0] == '\'' and value[value.len - 1] == '\'')))
    {
        return value[1 .. value.len - 1];
    }
    return value;
}

fn trimYamlScalar(value_in: []const u8) []const u8 {
    var value = std.mem.trim(u8, value_in, " \t\r");
    var quote: u8 = 0;
    var i: usize = 0;
    while (i < value.len) : (i += 1) {
        const c = value[i];
        if (quote != 0) {
            if (c == quote) quote = 0;
            continue;
        }
        if (c == '"' or c == '\'') {
            quote = c;
            continue;
        }
        if (c == '#' and (i == 0 or value[i - 1] == ' ' or value[i - 1] == '\t')) {
            value = std.mem.trimEnd(u8, value[0..i], " \t");
            break;
        }
    }
    return stripQuotes(value);
}

fn splitYamlKeyValue(line: []const u8) ?YamlKeyValue {
    var quote: u8 = 0;
    var i: usize = 0;
    while (i < line.len) : (i += 1) {
        const c = line[i];
        if (quote != 0) {
            if (c == quote) quote = 0;
            continue;
        }
        if (c == '"' or c == '\'') {
            quote = c;
            continue;
        }
        if (c == '#' and (i == 0 or line[i - 1] == ' ' or line[i - 1] == '\t')) break;
        if (c == ':') {
            const key = stripQuotes(std.mem.trim(u8, line[0..i], " \t\r"));
            if (key.len == 0) return null;
            return .{ .key = key, .value = std.mem.trim(u8, line[i + 1 ..], " \t\r") };
        }
    }
    return null;
}

fn findFlowMappingValue(content: []const u8, wanted_key: []const u8) ?[]const u8 {
    const body = std.mem.trim(u8, stripUtf8Bom(content), " \t\r\n");
    if (body.len < 2 or body[0] != '{') return null;
    var close = body.len;
    while (close > 0 and (body[close - 1] == ' ' or body[close - 1] == '\t' or
        body[close - 1] == '\r' or body[close - 1] == '\n'))
    {
        close -= 1;
    }
    if (close == 0 or body[close - 1] != '}') return null;
    const inner = body[1 .. close - 1];
    var i: usize = 0;
    while (i < inner.len) {
        while (i < inner.len and (inner[i] == ' ' or inner[i] == '\t' or
            inner[i] == '\r' or inner[i] == '\n' or inner[i] == ','))
        {
            i += 1;
        }
        if (i >= inner.len) break;
        const key_start = i;
        var quote: u8 = 0;
        var colon: ?usize = null;
        while (i < inner.len) : (i += 1) {
            const c = inner[i];
            if (quote != 0) {
                if (c == quote) quote = 0;
                continue;
            }
            if (c == '"' or c == '\'') {
                quote = c;
                continue;
            }
            if (c == ':') {
                colon = i;
                break;
            }
            if (c == ',') break;
        }
        const colon_idx = colon orelse {
            if (i < inner.len) i += 1;
            continue;
        };
        const key = stripQuotes(std.mem.trim(u8, inner[key_start..colon_idx], " \t\r\n"));
        i = colon_idx + 1;
        const value_start = i;
        var value_quote: u8 = 0;
        var depth: usize = 0;
        while (i < inner.len) : (i += 1) {
            const c = inner[i];
            if (value_quote != 0) {
                if (c == value_quote) value_quote = 0;
                continue;
            }
            if (c == '"' or c == '\'') {
                value_quote = c;
                continue;
            }
            if (c == '{' or c == '[') {
                depth += 1;
                continue;
            }
            if (c == '}' or c == ']') {
                if (depth > 0) depth -= 1;
                continue;
            }
            if (c == ',' and depth == 0) break;
        }
        const raw_value = std.mem.trim(u8, inner[value_start..i], " \t\r\n");
        if (std.mem.eql(u8, key, wanted_key)) return raw_value;
        if (i < inner.len and inner[i] == ',') i += 1;
    }
    return null;
}

fn parseSkillsModeFromYaml(content: []const u8) SkillsModeLookup {
    const body = stripUtf8Bom(content);
    var in_sandbox = false;
    var sandbox_indent: usize = 0;
    var child_indent: ?usize = null;
    var lines = std.mem.splitScalar(u8, body, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, " \t\r");
        if (line.len == 0) continue;
        var indent: usize = 0;
        while (indent < line.len and line[indent] == ' ') indent += 1;
        const trimmed = std.mem.trimStart(u8, line[indent..], " \t");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;
        if (!in_sandbox) {
            if (indent != 0) continue;
            const kv = splitYamlKeyValue(trimmed) orelse continue;
            if (!std.mem.eql(u8, kv.key, "sandboxOptions")) continue;
            const rest = std.mem.trim(u8, kv.value, " \t");
            if (rest.len > 0 and rest[0] == '{') {
                if (findFlowMappingValue(rest, "skills")) |raw_value| {
                    const value = trimYamlScalar(raw_value);
                    return .{ .present = true, .mode = SkillsMode.parse(value) };
                }
                continue;
            }
            if (rest.len > 0 and rest[0] != '#') continue;
            in_sandbox = true;
            sandbox_indent = indent;
            child_indent = null;
            continue;
        }
        if (indent <= sandbox_indent) {
            in_sandbox = false;
            continue;
        }
        if (child_indent) |ci| {
            if (indent != ci) continue;
        } else {
            child_indent = indent;
        }
        const kv = splitYamlKeyValue(trimmed) orelse continue;
        if (!std.mem.eql(u8, kv.key, "skills")) continue;
        const value = trimYamlScalar(kv.value);
        return .{ .present = true, .mode = SkillsMode.parse(value) };
    }
    return .{};
}

fn isSafeTemplateFilename(value: []const u8) bool {
    if (value.len == 0) return false;
    if (value[0] == '-') return false;
    if (std.mem.indexOfScalar(u8, value, '/') != null) return false;
    if (std.mem.indexOfScalar(u8, value, '\\') != null) return false;
    if (std.mem.indexOf(u8, value, "..") != null) return false;
    for (value) |b| {
        if (b < 0x21 or b > 0x7e or b == '#') return false;
    }
    return true;
}

fn stripInlineComment(value_in: []const u8) []const u8 {
    return trimYamlScalar(value_in);
}

fn parseTemplateFilename(content: []const u8) ?[]const u8 {
    const body = stripUtf8Bom(content);
    const marker = "# perithek-template:";
    var found: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, body, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0) continue;
        if (line[0] != '#') break;
        if (!std.mem.startsWith(u8, line, marker)) continue;
        const value = trimYamlScalar(line[marker.len..]);
        if (!isSafeTemplateFilename(value)) return null;
        if (found != null) return null;
        found = value;
    }
    return found;
}

fn parseSidecarTemplate(content: []const u8) ?[]const u8 {
    if (findFlowMappingValue(content, "template")) |raw_value| {
        const value = trimYamlScalar(raw_value);
        if (!isSafeTemplateFilename(value)) return null;
        return value;
    }
    const body = stripUtf8Bom(content);
    var lines = std.mem.splitScalar(u8, body, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, " \t\r");
        if (line.len == 0 or line[0] == ' ' or line[0] == '\t' or line[0] == '#') continue;
        const kv = splitYamlKeyValue(line) orelse continue;
        if (!std.mem.eql(u8, kv.key, "template")) continue;
        const value = trimYamlScalar(kv.value);
        if (!isSafeTemplateFilename(value)) return null;
        return value;
    }
    return null;
}

fn freeSkillStrings(allocator: std.mem.Allocator, items: [][]u8) void {
    for (items) |item| allocator.free(item);
    if (items.len > 0) allocator.free(items);
}

/// Pure shared skills store facade (`SKL-MGT-001.I1`, `I2`, `I4`, `I5`, `I7`).
/// @implements(SKL-MGT-001.I1#6e61a526)
/// @implements(SKL-MGT-001.I2#46c6cc3f)
/// @implements(SKL-MGT-001.I4#bd933b10)
/// @implements(SKL-MGT-001.I5#cbb9c18c)
/// @implements(SKL-MGT-001.I7#25809b26)
pub const Manager = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    local_path: []u8,
    templates_dir: ?[]u8 = null,
    skills_mode: SkillsMode = .readonly,
    store: ?[]u8 = null,
    skills: [][]u8 = &.{},
    last_error_text: ?[]u8 = null,

    const max_file_bytes: usize = 1024 * 1024;
    pub const max_preview_bytes: usize = 4096;

    pub fn init(allocator: std.mem.Allocator, io: std.Io, options: Options) Error!Manager {
        security.input.validateHostPath(options.local_path) catch return error.InvalidLocalPath;
        if (options.templates_dir) |tdir| {
            security.input.validateHostPath(tdir) catch return error.InvalidLocalPath;
        }
        const local = allocator.dupe(u8, options.local_path) catch return error.OutOfMemory;
        const templates: ?[]u8 = if (options.templates_dir) |tdir|
            allocator.dupe(u8, tdir) catch {
                allocator.free(local);
                return error.OutOfMemory;
            }
        else
            null;
        var mgr = Manager{
            .allocator = allocator,
            .io = io,
            .local_path = local,
            .templates_dir = templates,
        };
        errdefer mgr.deinit();
        mgr.refreshMode() catch |err| return err;
        return mgr;
    }

    pub fn deinit(self: *Manager) void {
        if (self.store) |store| self.allocator.free(store);
        freeSkillStrings(self.allocator, self.skills);
        if (self.last_error_text) |text| self.allocator.free(text);
        self.allocator.free(self.local_path);
        if (self.templates_dir) |tdir| self.allocator.free(tdir);
        self.* = undefined;
    }

    pub fn mode(self: *const Manager) SkillsMode {
        return self.skills_mode;
    }

    pub fn storePath(self: *const Manager) []const u8 {
        return self.store orelse "";
    }

    pub fn count(self: *const Manager) usize {
        return self.skills.len;
    }

    pub fn skillAt(self: *const Manager, index: usize) ?[]const u8 {
        if (index >= self.skills.len) return null;
        return self.skills[index];
    }

    pub fn lastErrorMessage(self: *const Manager) []const u8 {
        return self.last_error_text orelse "";
    }

    pub fn errorMessage(err: Error) []const u8 {
        return switch (err) {
            error.OutOfMemory => "out of memory",
            error.InvalidLocalPath => "invalid sbxenv.yaml path",
            error.InvalidSkillName => "invalid skill name (1-64 printable ASCII, no leading '-', whitespace, separators, '..' or controls)",
            error.InvalidRepository => "invalid repository (use HTTPS/SSH Git URL or GitHub owner/repo)",
            error.InvalidFilter => "invalid skill filter (comma-separated skill names)",
            error.BackendFailed => "sbx skills operation failed",
        };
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

    fn readOptionalFile(self: *Manager, path: []const u8) Error!?[]u8 {
        return std.Io.Dir.cwd().readFileAlloc(self.io, path, self.allocator, .limited(max_file_bytes)) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
    }

    fn refreshMode(self: *Manager) Error!void {
        const local_content = try self.readOptionalFile(self.local_path);
        defer if (local_content) |bytes| self.allocator.free(bytes);

        const dir = std.fs.path.dirname(self.local_path) orelse ".";
        const sidecar_path = std.fmt.allocPrint(self.allocator, "{s}/.perithek.yaml", .{dir}) catch return error.OutOfMemory;
        defer self.allocator.free(sidecar_path);
        const sidecar_content = try self.readOptionalFile(sidecar_path);
        defer if (sidecar_content) |bytes| self.allocator.free(bytes);

        var template_name: ?[]const u8 = null;
        if (sidecar_content) |sidecar| template_name = parseSidecarTemplate(sidecar);
        if (template_name == null) {
            if (local_content) |local| template_name = parseTemplateFilename(local);
        }

        var resolved: ?SkillsMode = null;
        if (template_name) |tpl_name| {
            if (self.templates_dir) |tdir| {
                const trimmed = std.mem.trimEnd(u8, tdir, "/");
                const path = std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ trimmed, tpl_name }) catch return error.OutOfMemory;
                defer self.allocator.free(path);
                const tpl_content = try self.readOptionalFile(path);
                defer if (tpl_content) |bytes| self.allocator.free(bytes);
                if (tpl_content) |tpl_bytes| {
                    const lookup = parseSkillsModeFromYaml(tpl_bytes);
                    if (lookup.present) resolved = lookup.mode;
                }
            }
        }
        if (local_content) |local| {
            const lookup = parseSkillsModeFromYaml(local);
            if (lookup.present) resolved = lookup.mode;
        }
        self.skills_mode = resolved orelse .readonly;
    }

    fn freeList(self: *Manager) void {
        if (self.store) |store| self.allocator.free(store);
        self.store = null;
        freeSkillStrings(self.allocator, self.skills);
        self.skills = &.{};
    }

    /// Replace the cached store listing, sorting skills lexicographically.
    pub fn replaceList(self: *Manager, list: sandbox.backend.SkillsList) void {
        self.freeList();
        self.store = list.store;
        self.skills = list.skills;
        std.mem.sort([]u8, self.skills, {}, struct {
            fn lessThan(_: void, a: []u8, b: []u8) bool {
                return std.mem.order(u8, a, b) == .lt;
            }
        }.lessThan);
    }

    /// Steal the owned listing for transfer across a background worker thread.
    pub fn takeList(self: *Manager) sandbox.backend.SkillsList {
        const store = self.store orelse @constCast(&[_]u8{});
        const skills = self.skills;
        self.store = null;
        self.skills = &.{};
        return .{ .store = store, .skills = skills };
    }

    /// Fetch the skills store listing via `SbxBackend.listSkills`, preserving
    /// the last valid list on error (`SKL-MGT-001.E2`).
    pub fn refreshFromBackend(self: *Manager, backend: sandbox.backend.SbxBackend) Error!void {
        self.clearError();
        self.refreshMode() catch |err| return err;
        switch (backend.listSkills(self.allocator)) {
            .ok => |list| self.replaceList(list),
            .err => |be_val| {
                var be = be_val;
                defer be.deinit(self.allocator);
                try self.setBackendError("skills ls failed", &be);
                return error.BackendFailed;
            },
        }
    }

    pub fn loadFromBackend(self: *Manager, backend: sandbox.backend.SbxBackend) Error!void {
        return self.refreshFromBackend(backend);
    }

    /// Parse an optional comma-separated skill filter, validating every name.
    pub fn parseFilters(self: *const Manager, allocator: std.mem.Allocator, raw: []const u8) Error![][]u8 {
        _ = self;
        const trimmed = std.mem.trim(u8, raw, " \t");
        if (trimmed.len == 0) return &.{};
        var result: std.ArrayList([]u8) = .empty;
        errdefer {
            for (result.items) |item| allocator.free(item);
            result.deinit(allocator);
        }
        var parts = std.mem.splitScalar(u8, trimmed, ',');
        while (parts.next()) |part_raw| {
            const part = std.mem.trim(u8, part_raw, " \t");
            if (part.len == 0) return error.InvalidFilter;
            security.input.validateSkillName(part) catch return error.InvalidSkillName;
            const copy = allocator.dupe(u8, part) catch return error.OutOfMemory;
            errdefer allocator.free(copy);
            result.append(allocator, copy) catch return error.OutOfMemory;
        }
        return result.toOwnedSlice(allocator) catch return error.OutOfMemory;
    }

    pub fn freeFilters(self: *const Manager, allocator: std.mem.Allocator, filters: [][]u8) void {
        _ = self;
        freeSkillStrings(allocator, filters);
    }

    pub fn validateAddInputs(self: *Manager, repository: []const u8, filter_raw: []const u8) Error!void {
        self.clearError();
        security.input.validateSkillRepo(repository) catch return error.InvalidRepository;
        const trimmed = std.mem.trim(u8, filter_raw, " \t");
        if (trimmed.len == 0) return;
        var parts = std.mem.splitScalar(u8, trimmed, ',');
        while (parts.next()) |part_raw| {
            const part = std.mem.trim(u8, part_raw, " \t");
            if (part.len == 0) return error.InvalidFilter;
            security.input.validateSkillName(part) catch return error.InvalidSkillName;
        }
    }

    /// @implements(SKL-MGT-001.I4#bd933b10)
    pub fn addFromGit(self: *Manager, backend: sandbox.backend.SbxBackend, repository: []const u8, filter_raw: []const u8, force: bool) Error!void {
        self.clearError();
        try self.validateAddInputs(repository, filter_raw);
        const filters = try self.parseFilters(self.allocator, filter_raw);
        defer self.freeFilters(self.allocator, filters);
        var views: std.ArrayList([]const u8) = .empty;
        defer views.deinit(self.allocator);
        for (filters) |item| views.append(self.allocator, item) catch return error.OutOfMemory;
        switch (backend.addSkills(self.allocator, .{
            .repository = repository,
            .skills = views.items,
            .force = force,
        })) {
            .ok => {},
            .err => |be_val| {
                var be = be_val;
                defer be.deinit(self.allocator);
                try self.setBackendError("skills add failed", &be);
                return error.BackendFailed;
            },
        }
    }

    /// @implements(SKL-MGT-001.I4#bd933b10)
    pub fn importPreview(self: *Manager, backend: sandbox.backend.SbxBackend) Error![]u8 {
        self.clearError();
        switch (backend.importSkills(self.allocator, .{ .dry_run = true, .force = false })) {
            .ok => |bytes| {
                defer self.allocator.free(bytes);
                return sanitizePreviewText(self.allocator, bytes, null) catch return error.OutOfMemory;
            },
            .err => |be_val| {
                var be = be_val;
                defer be.deinit(self.allocator);
                try self.setBackendError("skills import preview failed", &be);
                return error.BackendFailed;
            },
        }
    }

    /// @implements(SKL-MGT-001.I4#bd933b10)
    pub fn importLocal(self: *Manager, backend: sandbox.backend.SbxBackend, force: bool) Error!void {
        self.clearError();
        switch (backend.importSkills(self.allocator, .{ .dry_run = false, .force = force })) {
            .ok => |bytes| self.allocator.free(bytes),
            .err => |be_val| {
                var be = be_val;
                defer be.deinit(self.allocator);
                try self.setBackendError("skills import failed", &be);
                return error.BackendFailed;
            },
        }
    }

    /// @implements(SKL-MGT-001.I4#bd933b10)
    pub fn updateSkills(self: *Manager, backend: sandbox.backend.SbxBackend, skill: ?[]const u8) Error!void {
        self.clearError();
        if (skill) |value| {
            security.input.validateSkillName(value) catch return error.InvalidSkillName;
        }
        switch (backend.updateSkills(self.allocator, skill)) {
            .ok => {},
            .err => |be_val| {
                var be = be_val;
                defer be.deinit(self.allocator);
                try self.setBackendError("skills update failed", &be);
                return error.BackendFailed;
            },
        }
    }

    /// @implements(SKL-MGT-001.I4#bd933b10)
    pub fn removeSkill(self: *Manager, backend: sandbox.backend.SbxBackend, skill: []const u8) Error!void {
        self.clearError();
        security.input.validateSkillName(skill) catch return error.InvalidSkillName;
        switch (backend.removeSkill(self.allocator, skill)) {
            .ok => {},
            .err => |be_val| {
                var be = be_val;
                defer be.deinit(self.allocator);
                try self.setBackendError("skills rm failed", &be);
                return error.BackendFailed;
            },
        }
    }

    /// Read a bounded, sanitized `SKILL.md` preview for an installed skill.
    pub fn readPreview(self: *const Manager, allocator: std.mem.Allocator, skill: []const u8) error{OutOfMemory}!?[]u8 {
        security.input.validateSkillName(skill) catch return null;
        const store = self.store orelse return null;
        if (store.len == 0) return null;
        security.input.validateHostPath(store) catch return null;
        const trimmed = std.mem.trimEnd(u8, store, "/");
        const path = if (trimmed.len == 0)
            std.fmt.allocPrint(allocator, "/{s}/SKILL.md", .{skill}) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(allocator, "{s}/{s}/SKILL.md", .{ trimmed, skill }) catch return error.OutOfMemory;
        defer allocator.free(path);
        var raw_buf: [max_preview_bytes]u8 = undefined;
        const raw = std.Io.Dir.cwd().readFile(self.io, path, &raw_buf) catch return null;
        if (raw.len == 0) return null;
        return sanitizePreviewText(allocator, raw, max_preview_bytes) catch return error.OutOfMemory;
    }
};

fn sanitizePreviewText(allocator: std.mem.Allocator, raw: []const u8, max_bytes: ?usize) error{OutOfMemory}![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var lines = std.mem.splitScalar(u8, raw, '\n');
    var first = true;
    while (lines.next()) |raw_line| {
        if (!first) out.append(allocator, '\n') catch return error.OutOfMemory;
        first = false;
        const clean = security.display.sanitizeUiText(allocator, raw_line) catch return error.OutOfMemory;
        defer allocator.free(clean);
        out.appendSlice(allocator, clean) catch return error.OutOfMemory;
    }
    if (max_bytes) |limit| {
        if (out.items.len > limit) {
            var keep: usize = 0;
            while (keep < out.items.len) {
                const seq_len = std.unicode.utf8ByteSequenceLength(out.items[keep]) catch 1;
                if (keep + seq_len > limit) break;
                keep += seq_len;
            }
            out.shrinkRetainingCapacity(keep);
        }
    }
    return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

// ============================================================================
// Tests
// ============================================================================

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectError = std.testing.expectError;
const expectEqualStrings = std.testing.expectEqualStrings;

fn readFixture(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
}

fn testAbsPath(tmp: *std.testing.TmpDir, allocator: std.mem.Allocator, sub: []const u8) ![]u8 {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(std.testing.io, &buf);
    if (sub.len == 0) return allocator.dupe(u8, buf[0..n]);
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ buf[0..n], sub });
}

const TestBackend = struct {
    allocator: std.mem.Allocator,
    skills_json: []const u8 = "{\"store\":\"\",\"skills\":[]}",
    import_output: []const u8 = "",
    fail: bool = false,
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
        return .{ .ok = {} };
    }

    fn importSkills(ctx: *anyopaque, allocator: std.mem.Allocator, options: sandbox.backend.SkillsImportOptions) sandbox.backend.Outcome([]u8) {
        const self: *TestBackend = @ptrCast(@alignCast(ctx));
        self.import_calls += 1;
        self.last_dry_run = options.dry_run;
        self.last_force = options.force;
        if (self.fail) return .{ .err = self.makeError() };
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
        return .{ .ok = {} };
    }

    fn removeSkill(ctx: *anyopaque, _: std.mem.Allocator, skill: []const u8) sandbox.backend.Outcome(void) {
        const self: *TestBackend = @ptrCast(@alignCast(ctx));
        self.rm_calls += 1;
        copy(&self.last_skill_buf, &self.last_skill_len, skill);
        if (self.fail) return .{ .err = self.makeError() };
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

test "SKL-MGT-001.I1 I2 parses fixture, sorts skills, reads mode and bounded sanitized preview" {
    // @test(SKL-MGT-001.I1#6e61a526)
    // @test(SKL-MGT-001.I2#46c6cc3f)
    const allocator = std.testing.allocator;
    const fixture_json = try readFixture(allocator, "testdata/sbx/json/skills_ls.json");
    defer allocator.free(fixture_json);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.createDirPath(std.testing.io, "store/pdf");
    try tmp.dir.createDirPath(std.testing.io, "store/frontend-design");
    const store = try testAbsPath(&tmp, allocator, "store");
    defer allocator.free(store);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.yaml",
        .data = "schemaVersion: 1\nagent: claude\nworkspace: .\nsandboxOptions:\n  skills: readwrite\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "# perithek-template: team.yaml\nschemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "store/pdf/SKILL.md",
        .data = "name: pdf\ndescription: Work with PDFs \x1b]2;RED\x07 ok \x1b[31mred\x1b[0m\n",
    });
    var many_x: [5000]u8 = @splat('x');
    const long_preview = try std.fmt.allocPrint(allocator, "name: frontend-design\n{s}", .{many_x[0..]});
    defer allocator.free(long_preview);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "store/frontend-design/SKILL.md", .data = long_preview });

    var backend = TestBackend.init(allocator);
    backend.skills_json = try std.fmt.allocPrint(allocator, "{{\"store\":\"{s}\",\"skills\":[\"pdf\",\"frontend-design\"]}}", .{store});
    defer allocator.free(backend.skills_json);

    var mgr = try Manager.init(allocator, std.testing.io, .{ .local_path = local_path, .templates_dir = templates_dir });
    defer mgr.deinit();
    try expectEqual(SkillsMode.readwrite, mgr.mode());
    try mgr.refreshFromBackend(backend.asBackend());
    try expectEqual(@as(usize, 2), mgr.count());
    try expectEqualStrings("frontend-design", mgr.skillAt(0).?);
    try expectEqualStrings("pdf", mgr.skillAt(1).?);
    try expectEqualStrings(store, mgr.storePath());

    const pdf_preview = (try mgr.readPreview(allocator, "pdf")).?;
    defer allocator.free(pdf_preview);
    try expect(std.mem.indexOf(u8, pdf_preview, "RED") == null);
    try expect(std.mem.indexOfScalar(u8, pdf_preview, 0x1b) == null);
    try expect(std.mem.indexOf(u8, pdf_preview, "name: pdf") != null);

    const long = (try mgr.readPreview(allocator, "frontend-design")).?;
    defer allocator.free(long);
    try expect(long.len <= Manager.max_preview_bytes);
    try expect(long.len > 0);

    try expect((try mgr.readPreview(allocator, "missing")) == null);
    try expect((try mgr.readPreview(allocator, "../escape")) == null);

    // Ground-truth fixture is actually fed through the manager backend refresh path.
    var fixture_backend = TestBackend.init(allocator);
    fixture_backend.skills_json = fixture_json;
    try mgr.refreshFromBackend(fixture_backend.asBackend());
    try expectEqual(@as(usize, 2), mgr.count());
    try expectEqualStrings("frontend-design", mgr.skillAt(0).?);
    try expectEqualStrings("pdf", mgr.skillAt(1).?);
    try expectEqualStrings("/tmp/sbx-skills-cap/sandboxes/sandboxes/agent-skills", mgr.storePath());

    // Local mode overrides template; fixture null skills parse as empty.
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "# perithek-template: team.yaml\nschemaVersion: 1\nsandboxOptions:\n  skills: \"off\"\n",
    });
    try mgr.refreshFromBackend(backend.asBackend());
    try expectEqual(SkillsMode.off, mgr.mode());

    var backend2 = TestBackend.init(allocator);
    backend2.skills_json = "{\"store\":\"/tmp/store\",\"skills\":null}";
    try mgr.refreshFromBackend(backend2.asBackend());
    try expectEqual(@as(usize, 0), mgr.count());
    try expectEqualStrings("/tmp/store", mgr.storePath());

    // Invalid mode falls back to readonly.
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nsandboxOptions:\n  skills: bogus\n",
    });
    try mgr.refreshFromBackend(backend2.asBackend());
    try expectEqual(SkillsMode.readonly, mgr.mode());
}

test "SKL-MGT-001.I1 I2 resolves .perithek.yaml template and >4KiB files" {
    // @test(SKL-MGT-001.I1#6e61a526)
    // @test(SKL-MGT-001.I2#46c6cc3f)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);

    var big_template: std.ArrayList(u8) = .empty;
    defer big_template.deinit(allocator);
    for (0..200) |_| {
        try big_template.appendSlice(allocator, "# padding line 0123456789abcdefghijklmnopqrstuvwxyz\n");
    }
    try big_template.appendSlice(allocator, "schemaVersion: 1\nsandboxOptions:\n  skills: readwrite\n");
    try expect(big_template.items.len > 4096);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/sidecar.yaml", .data = big_template.items });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/legacy.yaml",
        .data = "schemaVersion: 1\nsandboxOptions:\n  skills: off\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".perithek.yaml",
        .data = "schemaVersion: 1\ntemplate: \"sidecar.yaml\"\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "# perithek-template: legacy.yaml\nschemaVersion: 1\nname: demo\n",
    });

    var mgr = try Manager.init(allocator, std.testing.io, .{ .local_path = local_path, .templates_dir = templates_dir });
    defer mgr.deinit();
    // Sidecar template wins over the legacy comment header.
    try expectEqual(SkillsMode.readwrite, mgr.mode());

    var big_local: std.ArrayList(u8) = .empty;
    defer big_local.deinit(allocator);
    for (0..120) |_| {
        try big_local.appendSlice(allocator, "# padding line 0123456789abcdefghijklmnopqrstuvwxyz\n");
    }
    try big_local.appendSlice(allocator, "schemaVersion: 1\nsandboxOptions:\n  skills: off\n");
    try expect(big_local.items.len > 4096);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = big_local.items });

    var backend = TestBackend.init(allocator);
    try mgr.refreshFromBackend(backend.asBackend());
    try expectEqual(SkillsMode.off, mgr.mode());
}

test "SKL-MGT-001.I4 I5 E1 validates before backend calls and preserves last list on failure" {
    // @test(SKL-MGT-001.I4#bd933b10)
    // @test(SKL-MGT-001.I5#cbb9c18c)
    // @test(SKL-MGT-001.E1#6a00120b)
    // @test(SKL-MGT-001.E2#63d8ea67)
    const allocator = std.testing.allocator;
    var backend = TestBackend.init(allocator);
    backend.skills_json = "{\"store\":\"/tmp/store\",\"skills\":[\"pdf\",\"alpha\"]}";
    backend.import_output = "would import \x1b[31mpdf\x1b[0m\n";
    var mgr = try Manager.init(allocator, std.testing.io, .{ .local_path = "/nonexistent-sbxenv.yaml" });
    defer mgr.deinit();
    try mgr.refreshFromBackend(backend.asBackend());
    try expectEqual(@as(usize, 2), mgr.count());

    try mgr.addFromGit(backend.asBackend(), "anthropics/skills", "pdf, frontend-design", true);
    try expectEqual(@as(usize, 1), backend.add_calls);
    try expectEqualStrings("anthropics/skills", backend.lastRepo());
    try expectEqualStrings("pdf", backend.last_filters_buf[0][0..backend.last_filters_len[0]]);
    try expectEqualStrings("frontend-design", backend.last_filters_buf[1][0..backend.last_filters_len[1]]);
    try expect(backend.last_force);

    const calls_before = backend.add_calls;
    try expectError(error.InvalidRepository, mgr.addFromGit(backend.asBackend(), "-bad", "", false));
    try expectError(error.InvalidRepository, mgr.addFromGit(backend.asBackend(), "http://github.com/a/b", "", false));
    try expectError(error.InvalidSkillName, mgr.addFromGit(backend.asBackend(), "a/b", "pdf/x", false));
    try expectError(error.InvalidSkillName, mgr.addFromGit(backend.asBackend(), "a/b", "-force", false));
    try expectError(error.InvalidSkillName, mgr.addFromGit(backend.asBackend(), "a/b", "bad name", false));
    try expectError(error.InvalidSkillName, mgr.addFromGit(backend.asBackend(), "a/b", "a/b", false));
    try expectError(error.InvalidFilter, mgr.addFromGit(backend.asBackend(), "a/b", "pdf,,x", false));
    try expectEqual(calls_before, backend.add_calls);

    const preview = try mgr.importPreview(backend.asBackend());
    defer allocator.free(preview);
    try expect(backend.last_dry_run);
    try expect(std.mem.indexOf(u8, preview, "would import pdf") != null);
    try expect(std.mem.indexOfScalar(u8, preview, 0x1b) == null);
    try expectEqual(@as(usize, 2), mgr.count());

    try mgr.importLocal(backend.asBackend(), true);
    try expect(!backend.last_dry_run);
    try expect(backend.last_force);

    try mgr.updateSkills(backend.asBackend(), "pdf");
    try expectEqualStrings("pdf", backend.lastSkill());
    try expect(!backend.last_update_all);
    try mgr.updateSkills(backend.asBackend(), null);
    try expect(backend.last_update_all);
    try expectError(error.InvalidSkillName, mgr.updateSkills(backend.asBackend(), "--all"));

    try mgr.removeSkill(backend.asBackend(), "pdf");
    try expectEqualStrings("pdf", backend.lastSkill());
    try expectError(error.InvalidSkillName, mgr.removeSkill(backend.asBackend(), "-pdf"));

    backend.fail = true;
    backend.error_stderr = "\x1b[31mboom\x1b[0m";
    try expectError(error.BackendFailed, mgr.refreshFromBackend(backend.asBackend()));
    try expectEqual(@as(usize, 2), mgr.count());
    try expectEqualStrings("alpha", mgr.skillAt(0).?);
    try expectEqualStrings("pdf", mgr.skillAt(1).?);
    try expect(std.mem.indexOf(u8, mgr.lastErrorMessage(), "boom") != null);
    try expect(std.mem.indexOfScalar(u8, mgr.lastErrorMessage(), 0x1b) == null);
    try expectError(error.BackendFailed, mgr.addFromGit(backend.asBackend(), "anthropics/skills", "", false));
    try expectError(error.BackendFailed, mgr.importPreview(backend.asBackend()));
    try expectError(error.BackendFailed, mgr.importLocal(backend.asBackend(), false));
    try expectError(error.BackendFailed, mgr.updateSkills(backend.asBackend(), null));
    try expectError(error.BackendFailed, mgr.removeSkill(backend.asBackend(), "pdf"));
    try expectEqual(@as(usize, 2), mgr.count());
}

test "SKL-MGT-001.I4 I7 manager is OOM safe on parse, refresh and mutations" {
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var backend = TestBackend.init(allocator);
            backend.skills_json = "{\"store\":\"/tmp/store\",\"skills\":[\"pdf\",\"alpha\"]}";
            backend.import_output = "would import pdf\n";
            var mgr = try Manager.init(allocator, std.testing.io, .{ .local_path = "/nonexistent-sbxenv.yaml" });
            defer mgr.deinit();
            try mgr.refreshFromBackend(backend.asBackend());
            try mgr.addFromGit(backend.asBackend(), "anthropics/skills", "pdf,alpha", true);
            const preview = try mgr.importPreview(backend.asBackend());
            allocator.free(preview);
            try mgr.importLocal(backend.asBackend(), false);
            try mgr.updateSkills(backend.asBackend(), "pdf");
            try mgr.removeSkill(backend.asBackend(), "pdf");
            const p = try mgr.readPreview(allocator, "pdf");
            if (p) |bytes| allocator.free(bytes);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "REVIEW-BUG skills mode parser ignores YAML flow mappings and invalid local fallback" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.yaml",
        .data = "schemaVersion: 1\nagent: claude\nworkspace: .\nsandboxOptions:\n  skills: readwrite\n",
    });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nsandboxOptions: {skills: readwrite}\n",
    });
    var flow_mgr = try Manager.init(allocator, std.testing.io, .{ .local_path = local_path, .templates_dir = templates_dir });
    defer flow_mgr.deinit();
    try std.testing.expectEqual(SkillsMode.readwrite, flow_mgr.mode());

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".perithek.yaml",
        .data = "schemaVersion: \"1\"\ntemplate: \"team.yaml\"\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nsandboxOptions:\n  skills: bogus\n",
    });
    var invalid_mgr = try Manager.init(allocator, std.testing.io, .{ .local_path = local_path, .templates_dir = templates_dir });
    defer invalid_mgr.deinit();
    try std.testing.expectEqual(SkillsMode.readonly, invalid_mgr.mode());
}

test "REVIEW-BUG skills template marker parser accepts trailing marker and ignores flow sidecar" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/readwrite.yaml",
        .data = "schemaVersion: 1\nsandboxOptions:\n  skills: readwrite\n",
    });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n# perithek-template: readwrite.yaml\n",
    });
    var trailing_mgr = try Manager.init(allocator, std.testing.io, .{ .local_path = local_path, .templates_dir = templates_dir });
    defer trailing_mgr.deinit();
    try std.testing.expectEqual(SkillsMode.readonly, trailing_mgr.mode());

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".perithek.yaml",
        .data = "{schemaVersion: \"1\", template: \"readwrite.yaml\"}\n",
    });
    var flow_mgr = try Manager.init(allocator, std.testing.io, .{ .local_path = local_path, .templates_dir = templates_dir });
    defer flow_mgr.deinit();
    try std.testing.expectEqual(SkillsMode.readwrite, flow_mgr.mode());
}

test "REVIEW-BUG skills preview sanitization strips newlines and exceeds max bytes" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "store/pdf");
    try tmp.dir.createDirPath(std.testing.io, "store/huge");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "store/pdf/SKILL.md",
        .data = "name: pdf\ndescription: Work with PDFs\n",
    });
    var bad: [4096]u8 = @splat(0xFF);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "store/huge/SKILL.md", .data = &bad });
    const store = try testAbsPath(&tmp, allocator, "store");
    defer allocator.free(store);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var backend = TestBackend.init(allocator);
    backend.skills_json = try std.fmt.allocPrint(allocator, "{{\"store\":\"{s}\",\"skills\":[\"pdf\",\"huge\"]}}", .{store});
    defer allocator.free(backend.skills_json);
    var mgr = try Manager.init(allocator, std.testing.io, .{ .local_path = local_path });
    defer mgr.deinit();
    try mgr.refreshFromBackend(backend.asBackend());

    const preview = (try mgr.readPreview(allocator, "pdf")) orelse return error.TestUnexpectedResult;
    defer allocator.free(preview);
    try std.testing.expect(std.mem.indexOfScalar(u8, preview, '\n') != null);

    const huge = (try mgr.readPreview(allocator, "huge")) orelse return error.TestUnexpectedResult;
    defer allocator.free(huge);
    try std.testing.expect(huge.len <= Manager.max_preview_bytes);

    backend.import_output = "line1\nline2\n";
    const import_preview = try mgr.importPreview(backend.asBackend());
    defer allocator.free(import_preview);
    try std.testing.expect(std.mem.indexOfScalar(u8, import_preview, '\n') != null);
}
