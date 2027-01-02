const std = @import("std");
pub const build_options = @import("build_options");

pub const security = @import("security");
pub const config = @import("config");
pub const sandbox = @import("sandbox");
pub const terminal = @import("terminal");
pub const tui = @import("tui");
pub const folders = @import("folders");
pub const network = @import("network");
pub const secrets = @import("secrets");
pub const skills = @import("skills");

const DialogVTable = tui.session.DialogProvider.VTable;
const KeyFnPtr = @typeInfo(@FieldType(DialogVTable, "key")).optional.child;
const KeyFn = @typeInfo(KeyFnPtr).pointer.child;
const KeyArgs = std.meta.ArgsTuple(KeyFn);
const VaxisKey = @typeInfo(KeyArgs).@"struct".field_types[3];
const DrawFnPtr = @typeInfo(@FieldType(DialogVTable, "draw")).optional.child;
const DrawFn = @typeInfo(DrawFnPtr).pointer.child;
const DrawArgs = std.meta.ArgsTuple(DrawFn);
const VaxisWindow = @typeInfo(DrawArgs).@"struct".field_types[2];

/// Composition-root dialog provider routing `[a]`/`[n]` to the network
/// controller, `[s]` to the sandbox-scoped secrets dialog, `[f]` to the
/// Folders dialog, `[e]` to the WYSIWYG editor, and `[k]` to the Skills store
/// (`FLD-IN-001`, `TUI-NAV-001.I2`, `SKL-IN-001`). Built-in `[t]` Theme and
/// `[c]` Settings modals are handled by the TUI session overlay state.
const CompositeDialogProvider = struct {
    network: tui.session.DialogProvider,
    secrets: tui.session.DialogProvider,
    folders: tui.session.DialogProvider,
    editor: tui.session.DialogProvider,
    skills: tui.session.DialogProvider,

    fn select(self: *const CompositeDialogProvider, kind: tui.focus.DialogKind) tui.session.DialogProvider {
        return switch (kind) {
            .secrets => self.secrets,
            .folders => self.folders,
            .editor => self.editor,
            .skills => self.skills,
            .approvals, .network, .theme, .settings => self.network,
        };
    }

    fn provider(self: *CompositeDialogProvider) tui.session.DialogProvider {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn open(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        const self: *CompositeDialogProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind);
        if (selected.vtable.open) |func| func(selected.ctx, host, kind);
    }

    fn close(ctx: ?*anyopaque, kind: tui.focus.DialogKind) void {
        const self: *CompositeDialogProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind);
        if (selected.vtable.close) |func| func(selected.ctx, kind);
    }

    fn key(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, vkey: VaxisKey) void {
        const self: *CompositeDialogProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind);
        if (selected.vtable.key) |func| func(selected.ctx, host, kind, vkey);
    }

    fn paste(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, text: []const u8) void {
        const self: *CompositeDialogProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind);
        if (selected.vtable.paste) |func| func(selected.ctx, host, kind, text);
    }

    fn event(ctx: ?*anyopaque, host: *tui.session.DialogHost, ev: *const sandbox.backend.Event) void {
        const self: *CompositeDialogProvider = @ptrCast(@alignCast(ctx.?));
        if (self.network.vtable.event) |func| func(self.network.ctx, host, ev);
    }

    fn draw(ctx: ?*anyopaque, host: *tui.session.DialogHost, win: VaxisWindow, kind: tui.focus.DialogKind) bool {
        const self: *CompositeDialogProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind);
        if (selected.vtable.draw) |func| return func(selected.ctx, host, win, kind);
        return false;
    }

    fn layer(ctx: ?*anyopaque, kind: tui.focus.DialogKind) tui.focus.DialogLayer {
        const self: *CompositeDialogProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind);
        if (selected.vtable.layer) |func| return func(selected.ctx, kind);
        return .root;
    }

    fn escapeSublayer(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        const self: *CompositeDialogProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind);
        if (selected.vtable.escapeSublayer) |func| func(selected.ctx, host, kind);
    }

    fn notice(ctx: ?*anyopaque, host: *tui.session.DialogHost, note: tui.router.Notice) void {
        const self: *CompositeDialogProvider = @ptrCast(@alignCast(ctx.?));
        const selected = if (note.dialog_kind) |kind| self.select(kind) else self.network;
        if (selected.vtable.notice) |func| func(selected.ctx, host, note);
    }

    fn tick(ctx: ?*anyopaque, host: *tui.session.DialogHost) void {
        const self: *CompositeDialogProvider = @ptrCast(@alignCast(ctx.?));
        // Always tick network and secrets so background dialog jobs finish and
        // join cleanly even if the user closed the modal with Esc.
        if (self.network.vtable.tick) |func| func(self.network.ctx, host);
        if (self.secrets.vtable.tick) |func| func(self.secrets.ctx, host);
        const kind = if (host.router.focus.dialog) |dlg| dlg.kind else return;
        if (kind == .folders) {
            if (self.folders.vtable.tick) |func| func(self.folders.ctx, host);
        } else if (kind == .editor) {
            if (self.editor.vtable.tick) |func| func(self.editor.ctx, host);
        } else if (kind == .skills) {
            if (self.skills.vtable.tick) |func| func(self.skills.ctx, host);
        }
    }

    fn shutdown(ctx: ?*anyopaque) void {
        const self: *CompositeDialogProvider = @ptrCast(@alignCast(ctx.?));
        if (self.network.vtable.shutdown) |func| func(self.network.ctx);
        if (self.secrets.vtable.shutdown) |func| func(self.secrets.ctx);
        if (self.folders.vtable.shutdown) |func| func(self.folders.ctx);
        if (self.editor.vtable.shutdown) |func| func(self.editor.ctx);
        if (self.skills.vtable.shutdown) |func| func(self.skills.ctx);
    }

    const vtable = tui.session.DialogProvider.VTable{
        .open = open,
        .close = close,
        .key = key,
        .paste = paste,
        .event = event,
        .draw = draw,
        .layer = layer,
        .escapeSublayer = escapeSublayer,
        .notice = notice,
        .tick = tick,
        .shutdown = shutdown,
    };
};

const FreshPolicySyncer = struct {
    fn sync(_: ?*anyopaque, allocator: std.mem.Allocator, request: terminal.cli.PolicySyncRequest) void {
        var effective = folders.sidecar.loadEffectivePolicies(
            allocator,
            request.io,
            request.local_path,
            request.templates_dir,
            null,
        ) catch |err| {
            security.log.warn("failed to load effective policies for sync", err);
            return;
        };
        defer effective.deinit(allocator);
        _ = folders.sidecar.syncDeclaredPolicies(
            allocator,
            request.backend,
            request.sandbox_name,
            &effective,
        ) catch |err| security.log.warn("failed to sync fresh sandbox policies", err);
    }

    fn syncer() terminal.cli.PolicySyncer {
        return .{ .ctx = null, .vtable = &vtable };
    }

    const vtable = terminal.cli.PolicySyncer.VTable{ .sync = sync };
};

/// Composition root. Dispatches TRM-IN-001 (agent invocation), TRM-IN-004
/// (`perithek edit [path]`), and TRM-IN-002 (`init` / `completion` and
/// help/version) via `terminal.cli`, wiring all modal dialogs, `[k]` Skills,
/// `[t]` Theme, `[e]` WYSIWYG editor, and fresh-sandbox policy sync into the
/// live TUI session via a composite `DialogProvider`.
/// @implements(TRM-IN-001#f26bec6d)
/// @implements(TRM-IN-002#9157cd1b)
/// @implements(TRM-IN-004#2341d897)
/// @implements(NET-IN-001#94a69b9d)
/// @implements(CRT-IN-001#0b6b1b00)
/// @implements(FLD-IN-001#682a61d9)
/// @implements(SKL-IN-001#c18b9e83)
pub fn main(init: std.process.Init) u8 {
    // Avoid eager host config loading before CLI dispatch: `--help`, `--version`,
    // `completion`, `init --no-wrappers`, and `run` load config only on demand.
    var network_dialogs = network.network_dialog.SessionDialogs.init();
    defer network_dialogs.deinit();
    var secrets_dialogs = secrets.dialog.SessionSecretsDialog.init(.{
        .io = init.io,
        .local_path = "./sbxenv.yaml",
    });
    defer secrets_dialogs.deinit();
    var folders_dialogs = folders.folders_dialog.SessionFoldersDialog.init(.{
        .io = init.io,
        .local_path = "./sbxenv.yaml",
    });
    defer folders_dialogs.deinit();
    var editor_dialogs = folders.editor_dialog.SessionEditorDialog.init(.{
        .io = init.io,
        .local_path = "./sbxenv.yaml",
    });
    defer editor_dialogs.deinit();
    var skills_dialogs = skills.dialog.SessionSkillsDialog.init(.{
        .io = init.io,
        .local_path = "./sbxenv.yaml",
        .sandbox_active = true,
    });
    defer skills_dialogs.deinit();

    var composite = CompositeDialogProvider{
        .network = network_dialogs.provider(),
        .secrets = secrets_dialogs.provider(),
        .folders = folders_dialogs.provider(),
        .editor = editor_dialogs.provider(),
        .skills = skills_dialogs.provider(),
    };
    const provider = composite.provider();
    return terminal.cli.runFromInitWithHooks(init, build_options.version, .{
        .env_store = folders.store.envStore(),
        .template_picker = folders.template_dialog.picker(),
        .session_runner = tui.session.runnerWithProvider(&provider),
        .env_editor = folders.editor_dialog.envEditor(),
        .policy_syncer = FreshPolicySyncer.syncer(),
    });
}
