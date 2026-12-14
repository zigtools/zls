//! - Store global state
//! - The main loop
//! - Job/Request scheduling
//! - many Request handlers defined here. Except for the major ones which are in `src/features`

const Server = @This();

const std = @import("std");
const zig_builtin = @import("builtin");
const build_options = @import("build_options");
const Config = @import("Config.zig");
const configuration = @import("configuration.zig");
const DocumentStore = @import("DocumentStore.zig");
const lsp = @import("lsp");
const types = lsp.types;
const Analyser = @import("analysis.zig");
const offsets = @import("offsets.zig");
const tracy = @import("tracy");
const diff = @import("diff.zig");
const Uri = @import("Uri.zig");
const bsp = @import("bsp.zig");
const InternPool = @import("analyser/analyser.zig").InternPool;
const DiagnosticsCollection = @import("DiagnosticsCollection.zig");

const semantic_tokens = @import("features/semantic_tokens.zig");
const code_actions = @import("features/code_actions.zig");
const diagnostics_gen = @import("features/diagnostics.zig");

const BuildOnSave = bsp.BuildOnSave;

const log = std.log.scoped(.server);

// public fields
io: std.Io,
allocator: std.mem.Allocator,
config_manager: *configuration.Manager,
document_store: DocumentStore,
transport: ?*@import("Transport.zig"),
offset_encoding: offsets.Encoding = .@"utf-16",
status: Status = .uninitialized,

// private fields
wait_group: std.Io.Group = .init,
ip: InternPool,
/// Stores messages that should be displayed with `window/showMessage` once the server has been initialized.
pending_show_messages: std.ArrayList(types.window.ShowMessageParams) = .empty,
client_capabilities: ClientCapabilities = .{},
diagnostics_collection: DiagnosticsCollection,
workspaces: std.ArrayList(Workspace) = .empty,

// Code was based off of https://github.com/andersfr/zig-lsp/blob/master/server.zig

const ClientCapabilities = struct {
    supports_snippets: bool = false,
    supports_apply_edits: bool = false,
    supports_will_save_wait_until: bool = false,
    supports_publish_diagnostics: bool = false,
    supports_code_action_fixall: bool = false,
    supports_semantic_tokens_overlapping: bool = false,
    hover_supports_md: bool = false,
    signature_help_supports_md: bool = false,
    completion_doc_supports_md: bool = false,
    supports_completion_insert_replace_support: bool = false,
    /// deprecated can be marked through the `CompletionItem.deprecated` field
    supports_completion_deprecated_old: bool = false,
    /// deprecated can be marked through the `CompletionItem.tags` field
    supports_completion_deprecated_tag: bool = false,
    label_details_support: bool = false,
    /// The client supports `workspace/configuration` requests.
    supports_configuration: bool = false,
    /// The client supports dynamically registering for the `workspace/didChangeConfiguration` notification.
    supports_workspace_did_change_configuration_dynamic_registration: bool = false,
    /// The client supports dynamically registering for the `workspace/didChangeWatchedFiles` notification.
    supports_workspace_did_change_watched_files: bool = false,
    supports_textDocument_definition_linkSupport: bool = false,
    /// The detail entries for big structs such as std.zig.CrossTarget were
    /// bricking the preview window in Sublime Text.
    /// https://github.com/zigtools/zls/pull/261
    max_detail_length: u32 = 1024 * 1024,
    client_name: ?[]const u8 = null,

    fn deinit(self: *ClientCapabilities, allocator: std.mem.Allocator) void {
        if (self.client_name) |name| allocator.free(name);
        self.* = undefined;
    }
};

pub const Error = error{
    ParseError,
    InvalidRequest,
    MethodNotFound,
    InvalidParams,
    InternalError,
    /// Error code indicating that a server received a notification or
    /// request before the server has received the `initialize` request.
    ServerNotInitialized,
    /// A request failed but it was syntactically correct, e.g the
    /// method name was known and the parameters were valid. The error
    /// message should contain human readable information about why
    /// the request failed.
    ///
    /// @since 3.17.0
    RequestFailed,
    /// The server cancelled the request. This error code should
    /// only be used for requests that explicitly support being
    /// server cancellable.
    ///
    /// @since 3.17.0
    ServerCancelled,
    /// The server detected that the content of a document got
    /// modified outside normal conditions. A server should
    /// NOT send this error code if it detects a content change
    /// in it unprocessed messages. The result even computed
    /// on an older state might still be useful for the client.
    ///
    /// If a client decides that a result is not of any use anymore
    /// the client should cancel the request.
    ContentModified,
    /// The client has canceled a request and a server as detected
    /// the cancel.
    RequestCancelled,
} || std.mem.Allocator.Error || std.Io.Cancelable;

pub const Status = enum {
    /// the server has not received a `initialize` request
    uninitialized,
    /// the server has received a `initialize` request and is awaiting the `initialized` notification
    initializing,
    /// the server has been initialized and is ready to received requests
    initialized,
    /// the server has been shutdown and can't handle any more requests
    shutdown,
    /// the server is received a `exit` notification and has been shutdown
    exiting_success,
    /// the server is received a `exit` notification but has not been shutdown
    exiting_failure,
};

fn sendMessageToClient(
    server: *Server,
    comptime T: type,
    message: T,
) std.mem.Allocator.Error!void {
    const transport = server.transport orelse return;
    try transport.writeMessage(server.io, server.allocator, T, message);
}

/// Send a `window/showMessage` notification to the client that will display a message in the user interface.
pub fn showMessage(
    server: *Server,
    message_type: types.window.MessageType,
    comptime fmt: []const u8,
    args: anytype,
) void {
    var message = server.allocator.print(fmt, args) catch return;
    defer server.allocator.free(message);
    switch (message_type) {
        .Error => log.err("{s}", .{message}),
        .Warning => log.warn("{s}", .{message}),
        .Info => log.info("{s}", .{message}),
        .Log, .Debug => log.debug("{s}", .{message}),
        _ => log.debug("{s}", .{message}),
    }
    switch (server.status) {
        .uninitialized => {
            server.pending_show_messages.ensureUnusedCapacity(server.allocator, 1) catch return;
            server.pending_show_messages.appendAssumeCapacity(.{
                .type = message_type,
                .message = message,
            });
            message = "";
            return;
        },
        .initializing,
        .initialized,
        => {},
        .shutdown,
        .exiting_success,
        .exiting_failure,
        => return,
    }

    server.sendMessageToClient(lsp.TypedJsonRPCNotification(types.window.ShowMessageParams), .{
        .method = "window/showMessage",
        .params = .{
            .type = message_type,
            .message = message,
        },
    }) catch |err| {
        log.warn("failed to show message: {}", .{err});
    };
}

pub fn initAnalyser(server: *Server, arena: std.mem.Allocator, handle: ?*DocumentStore.Handle) Analyser {
    return .init(
        server.allocator,
        arena,
        &server.document_store,
        &server.ip,
        handle,
    );
}

/// If `force_autofix` is enabled, implement autofix without relying on a `source.fixall` code action.
pub fn autofixWorkaround(server: *Server) enum {
    /// Autofix is implemented using `textDocument/willSaveWaitUntil`.
    will_save_wait_until,
    /// Autofix is implemented by send a `workspace/applyEdit` request after receiving a `textDocument/didSave` notification.
    on_save,
    /// No workaround implementation of autofix is possible.
    unavailable,
    /// The `force_autofix` config option is disabled.
    none,
} {
    if (!server.config_manager.config.force_autofix) return .none;
    if (server.client_capabilities.supports_will_save_wait_until) return .will_save_wait_until;
    if (server.client_capabilities.supports_apply_edits) return .on_save;
    return .unavailable;
}

/// caller owns returned memory.
fn autofix(server: *Server, arena: std.mem.Allocator, handle: *DocumentStore.Handle) error{ Canceled, OutOfMemory }!std.ArrayList(types.TextEdit) {
    if (handle.tree.errors.len != 0) return .empty;
    if (handle.tree.mode == .zon) return .empty;

    var error_bundle = try diagnostics_gen.getAstCheckDiagnostics(server, handle);
    defer error_bundle.deinit(server.allocator);
    if (error_bundle.errorMessageCount() == 0) return .empty;

    var analyser = server.initAnalyser(arena, handle);
    defer analyser.deinit();

    var builder: code_actions.Builder = .{
        .arena = arena,
        .analyser = &analyser,
        .handle = handle,
        .offset_encoding = server.offset_encoding,
        .only_kinds = .init(.{
            .@"source.fixAll" = true,
        }),
    };

    try builder.generateCodeAction(error_bundle);
    for (builder.actions.items) |action| {
        std.debug.assert(action.kind.?.eql(.@"source.fixAll")); // We request only source.fixall code actions
    }

    defer builder.fixall_text_edits = .empty;
    return builder.fixall_text_edits;
}

fn generateDiagnostics(server: *Server, handle: *DocumentStore.Handle) void {
    if (!server.client_capabilities.supports_publish_diagnostics) return;
    const do = struct {
        fn do(param_server: *Server, param_handle: *DocumentStore.Handle) std.Io.Cancelable!void {
            diagnostics_gen.generateDiagnostics(param_server, param_handle) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.OutOfMemory => {},
            };
        }
    }.do;
    server.wait_group.async(server.io, do, .{ server, handle });
}

fn initializeHandler(server: *Server, arena: std.mem.Allocator, request: types.InitializeParams) Error!types.InitializeResult {
    var support_full_semantic_tokens = true;

    if (request.clientInfo) |clientInfo| {
        server.client_capabilities.client_name = try server.allocator.dupe(u8, clientInfo.name);

        if (std.mem.startsWith(u8, clientInfo.name, "Visual Studio Code") or
            std.mem.startsWith(u8, clientInfo.name, "VSCodium") or
            std.mem.startsWith(u8, clientInfo.name, "Code - OSS"))
        {
            // VS Code doesn't really utilize `textDocument/semanticTokens/range`.
            // This will cause some visual artifacts when scrolling through the
            // document quickly but will considerably improve performance
            // especially on large files.
            support_full_semantic_tokens = false;
        } else if (std.mem.eql(u8, clientInfo.name, "Sublime Text LSP")) {
            server.client_capabilities.max_detail_length = 256;
        } else if (std.mem.startsWith(u8, clientInfo.name, "emacs")) {
            // Assumes that `emacs` means `emacs-lsp/lsp-mode`. Eglot uses `Eglot`.
        }
    }

    if (request.capabilities.general) |general| {
        if (general.positionEncodings) |position_encodings| {
            server.offset_encoding = outer: for (position_encodings) |encoding| {
                switch (encoding) {
                    .@"utf-8" => break :outer .@"utf-8",
                    .@"utf-16" => break :outer .@"utf-16",
                    .@"utf-32" => break :outer .@"utf-32",
                    .custom_value => {},
                }
            } else server.offset_encoding;
        }
    }
    server.diagnostics_collection.offset_encoding = server.offset_encoding;

    if (request.capabilities.textDocument) |textDocument| {
        server.client_capabilities.supports_publish_diagnostics = textDocument.publishDiagnostics != null;
        if (textDocument.hover) |hover| {
            if (hover.contentFormat) |content_format| {
                for (content_format) |format| {
                    if (format == .plaintext) {
                        break;
                    }
                    if (format == .markdown) {
                        server.client_capabilities.hover_supports_md = true;
                        break;
                    }
                }
            }
        }
        if (textDocument.completion) |completion| {
            if (completion.completionItem) |completionItem| {
                server.client_capabilities.label_details_support = completionItem.labelDetailsSupport orelse false;
                server.client_capabilities.supports_snippets = completionItem.snippetSupport orelse false;
                server.client_capabilities.supports_completion_deprecated_old = completionItem.deprecatedSupport orelse false;
                server.client_capabilities.supports_completion_insert_replace_support = completionItem.insertReplaceSupport orelse false;
                if (completionItem.tagSupport) |tagSupport| {
                    for (tagSupport.valueSet) |tag| {
                        switch (tag) {
                            .Deprecated => {
                                server.client_capabilities.supports_completion_deprecated_tag = true;
                                break;
                            },
                            _ => {},
                        }
                    }
                }
                if (completionItem.documentationFormat) |documentation_format| {
                    for (documentation_format) |format| {
                        if (format == .plaintext) {
                            break;
                        }
                        if (format == .markdown) {
                            server.client_capabilities.completion_doc_supports_md = true;
                            break;
                        }
                    }
                }
            }
        }
        if (textDocument.synchronization) |synchronization| {
            server.client_capabilities.supports_will_save_wait_until = synchronization.willSaveWaitUntil orelse false;
        }
        if (textDocument.definition) |definition| {
            server.client_capabilities.supports_textDocument_definition_linkSupport = definition.linkSupport orelse false;
        }
        if (textDocument.signatureHelp) |signature_help_capabilities| {
            if (signature_help_capabilities.signatureInformation) |signature_information| {
                if (signature_information.documentationFormat) |content_format| {
                    for (content_format) |format| {
                        if (format == .plaintext) {
                            break;
                        }
                        if (format == .markdown) {
                            server.client_capabilities.signature_help_supports_md = true;
                            break;
                        }
                    }
                }
            }
        }
        if (textDocument.semanticTokens) |semanticTokens| {
            server.client_capabilities.supports_semantic_tokens_overlapping = semanticTokens.overlappingTokenSupport orelse false;
        }
    }

    if (request.capabilities.window) |window| {
        if (window.workDoneProgress) |wdp| {
            server.document_store.lsp_capabilities.supports_work_done_progress = wdp;
        }
    }

    if (request.capabilities.workspace) |workspace| {
        server.client_capabilities.supports_apply_edits = workspace.applyEdit orelse false;
        server.client_capabilities.supports_configuration = workspace.configuration orelse false;
        if (workspace.didChangeConfiguration) |did_change| {
            if (did_change.dynamicRegistration orelse false) {
                server.client_capabilities.supports_workspace_did_change_configuration_dynamic_registration = true;
            }
        }
        if (workspace.didChangeWatchedFiles) |did_change| {
            if (did_change.dynamicRegistration orelse false) {
                server.client_capabilities.supports_workspace_did_change_watched_files = true;
            }
        }
        if (workspace.semanticTokens) |workspace_semantic_tokens| {
            server.document_store.lsp_capabilities.supports_semantic_tokens_refresh = workspace_semantic_tokens.refreshSupport orelse false;
        }
        if (workspace.inlayHint) |inlay_hint| {
            server.document_store.lsp_capabilities.supports_inlay_hints_refresh = inlay_hint.refreshSupport orelse false;
        }
    }

    if (request.clientInfo) |clientInfo| {
        log.info("Client Info:      {s} ({s})", .{ clientInfo.name, clientInfo.version orelse "unknown version" });
    }
    log.debug("Offset Encoding:  '{t}'", .{server.offset_encoding});

    if (request.workspaceFolders) |workspace_folders| {
        for (workspace_folders) |src| {
            const uri = Uri.parse(arena, src.uri) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidParams,
            };
            try server.addWorkspace(uri);
        }
    }

    server.status = .initializing;

    {
        for (server.pending_show_messages.items) |params| {
            try server.sendMessageToClient(lsp.TypedJsonRPCNotification(lsp.types.window.ShowMessageParams), .{
                .method = "window/showMessage",
                .params = params,
            });
        }
        for (server.pending_show_messages.items) |params| server.allocator.free(params.message);
        server.pending_show_messages.clearAndFree(server.allocator);
    }

    if (request.initializationOptions) |initialization_options| {
        if (std.json.parseFromValueLeaky(configuration.UnresolvedConfig, arena, initialization_options, .{
            .ignore_unknown_fields = true,
        })) |*new_cfg| {
            try server.config_manager.setConfiguration(.lsp_initialization, new_cfg);
            if (server.client_capabilities.supports_configuration) {
                // Do not resolve configuration until we received `workspace/configuration`.
            } else {
                try server.resolveConfiguration();
            }
        } else |err| {
            log.err("failed to read initialization_options: {}", .{err});
        }
    }

    return .{
        .serverInfo = .{
            .name = "zls",
            .version = build_options.version_string,
        },
        .capabilities = .{
            .positionEncoding = switch (server.offset_encoding) {
                .@"utf-8" => .@"utf-8",
                .@"utf-16" => .@"utf-16",
                .@"utf-32" => .@"utf-32",
            },
            .signatureHelpProvider = .{
                .triggerCharacters = &.{"("},
                .retriggerCharacters = &.{","},
            },
            .textDocumentSync = .{
                .text_document_sync_options = .{
                    .openClose = true,
                    .change = .Incremental,
                    .save = .{ .bool = true },
                    .willSaveWaitUntil = true,
                },
            },
            .renameProvider = .{
                .rename_options = .{ .prepareProvider = true },
            },
            .completionProvider = .{
                .resolveProvider = false,
                .triggerCharacters = &.{ ".", ":", "@", "]", "\"", "/" },
                .completionItem = .{ .labelDetailsSupport = true },
            },
            .documentHighlightProvider = .{ .bool = true },
            .hoverProvider = .{ .bool = true },
            .codeActionProvider = .{ .code_action_options = .{ .codeActionKinds = code_actions.supported_code_actions } },
            .declarationProvider = .{ .bool = true },
            .definitionProvider = .{ .bool = true },
            .typeDefinitionProvider = .{ .bool = true },
            .referencesProvider = .{ .bool = true },
            .documentSymbolProvider = .{ .bool = true },
            .colorProvider = .{ .bool = false },
            .documentFormattingProvider = .{ .bool = true },
            .documentRangeFormattingProvider = .{ .bool = false },
            .foldingRangeProvider = .{ .bool = true },
            .selectionRangeProvider = .{ .bool = true },
            .workspaceSymbolProvider = .{ .bool = true },
            .workspace = .{
                .workspaceFolders = .{
                    .supported = true,
                    .changeNotifications = .{ .bool = true },
                },
            },
            .semanticTokensProvider = .{
                .semantic_tokens_options = .{
                    .full = .{ .bool = support_full_semantic_tokens },
                    .range = .{ .bool = true },
                    .legend = .{
                        .tokenTypes = @typeInfo(semantic_tokens.TokenType).@"enum".field_names,
                        .tokenModifiers = @typeInfo(semantic_tokens.TokenModifiers).@"struct".field_names,
                    },
                },
            },
            .inlayHintProvider = .{ .bool = true },
        },
    };
}

fn initializedHandler(server: *Server, arena: std.mem.Allocator, notification: types.InitializedParams) Error!void {
    _ = notification;

    if (server.status != .initializing) {
        log.warn("received a initialized notification but the server has not send a initialize request!", .{});
    }

    server.status = .initialized;

    if (server.client_capabilities.supports_configuration and
        server.client_capabilities.supports_workspace_did_change_configuration_dynamic_registration)
    {
        try server.registerCapability("workspace/didChangeConfiguration", null);
    }

    if (server.client_capabilities.supports_workspace_did_change_watched_files) {
        // `{ "watchers": [ { "globPattern": "**/*.{zig,zon}" } ] }`
        var watcher: std.json.ObjectMap = .empty;
        try watcher.putNoClobber(arena, "globPattern", .{ .string = "**/*.{zig,zon}" });
        var watchers_arr: std.json.Array = try .initCapacity(arena, 1);
        watchers_arr.appendAssumeCapacity(.{ .object = watcher });
        var fs_watcher_obj: std.json.ObjectMap = .empty;
        try fs_watcher_obj.putNoClobber(arena, "watchers", .{ .array = watchers_arr });
        const json_val: std.json.Value = .{ .object = fs_watcher_obj };

        try server.registerCapability("workspace/didChangeWatchedFiles", json_val);
    }

    if (server.client_capabilities.supports_configuration) {
        // We defer calling `server.resolveConfiguration()` until after workspace configuration has been received.
        try server.requestConfiguration();
    } else {
        // The client does not support the `workspace/configuration` (pull model) request
        // and it is unknown whether the client will use the
        // `workspace/didChangeConfiguration` (push model) notification instead.
        // In case they don't, we resolve configuration early and re-resolve if push model is used.
        try server.resolveConfiguration();
    }

    const rng_impl: std.Random.IoSource = .{ .io = server.io };
    const rng = rng_impl.interface();
    if (rng.intRangeLessThan(usize, 0, 32768) == 0) {
        server.showMessage(.Warning, "HELP ME, I AM STUCK INSIDE AN LSP!", .{});
    }
}

fn shutdownHandler(server: *Server, _: std.mem.Allocator, _: void) Error!?void {
    defer server.status = .shutdown;
    if (server.status != .initialized) return error.InvalidRequest; // received a shutdown request but the server is not initialized!
}

fn exitHandler(server: *Server, _: std.mem.Allocator, _: void) Error!void {
    server.status = switch (server.status) {
        .initialized => .exiting_failure,
        .shutdown => .exiting_success,
        else => unreachable,
    };
}

fn registerCapability(server: *Server, method: []const u8, registersOptions: ?types.LSPAny) Error!void {
    const id = try server.allocator.print("register-{s}", .{method});
    defer server.allocator.free(id);

    log.debug("Dynamically registering method '{s}'", .{method});

    try server.sendMessageToClient(lsp.TypedJsonRPCRequest(types.Registration.Params), .{
        .id = .{ .string = id },
        .method = "client/registerCapability",
        .params = .{
            .registrations = &.{
                .{
                    .id = id,
                    .method = method,
                    .registerOptions = registersOptions,
                },
            },
        },
    });
}

/// Request configuration options with the `workspace/configuration` request.
fn requestConfiguration(server: *Server) Error!void {
    const configuration_items: [1]types.workspace.configuration.Item = .{
        .{
            .section = "zls",
            .scopeUri = if (server.workspaces.items.len == 1) server.workspaces.items[0].uri.raw else null,
        },
    };

    try server.sendMessageToClient(lsp.TypedJsonRPCRequest(types.workspace.configuration.Params), .{
        .id = .{ .string = "i_haz_configuration" },
        .method = "workspace/configuration",
        .params = .{
            .items = &configuration_items,
        },
    });
}

/// Handle the response of the `workspace/configuration` request.
fn handleConfiguration(server: *Server, json: std.json.Value) error{ Canceled, OutOfMemory }!void {
    const tracy_zone = tracy.trace(@src());
    defer tracy_zone.end();

    const result: std.json.Value = switch (json) {
        .array => |arr| blk: {
            if (arr.items.len != 1) {
                log.err("Response to 'workspace/configuration' expects an array of size 1 but received {d}", .{arr.items.len});
                break :blk null;
            }
            break :blk switch (arr.items[0]) {
                .object => arr.items[0],
                .null => null,
                else => {
                    log.err("Response to 'workspace/configuration' expects an array of objects but got an array of {t}.", .{json});
                    break :blk null;
                },
            };
        },
        else => blk: {
            log.err("Response to 'workspace/configuration' expects an array but received {t}", .{json});
            break :blk null;
        },
    } orelse {
        try server.resolveConfiguration();
        return;
    };

    var arena_allocator: std.heap.ArenaAllocator = .init(server.allocator);
    defer arena_allocator.deinit();
    const arena = arena_allocator.allocator();

    var new_config = std.json.parseFromValueLeaky(
        configuration.UnresolvedConfig,
        arena,
        result,
        .{ .ignore_unknown_fields = true },
    ) catch |err| {
        log.err("Failed to parse response from 'workspace/configuration': {}", .{err});
        try server.resolveConfiguration();
        return;
    };

    const maybe_root_dir: ?[]const u8 = dir: {
        if (server.workspaces.items.len != 1) break :dir null;
        const workspace = server.workspaces.items[0];
        break :dir workspace.uri.toFsPath(arena) catch |err| {
            log.err("failed to parse root uri for workspace {s}: {}", .{ workspace.uri.raw, err });
            break :dir null;
        };
    };

    inline for (configuration.file_system_config_options) |file_config| {
        var runtime_known_config_name: []const u8 = ""; // avoid unnecessary function instantiations of `std.Io.Writer.print`
        runtime_known_config_name = file_config.name;
        const field: *?[]const u8 = &@field(new_config, file_config.name);
        if (field.*) |maybe_relative| resolve: {
            if (maybe_relative.len == 0) break :resolve;
            if (std.Io.Dir.path.isAbsolute(maybe_relative)) break :resolve;

            const root_dir = maybe_root_dir orelse {
                log.err("relative path only supported for {s} with exactly one workspace", .{runtime_known_config_name});
                break;
            };

            const absolute = try std.Io.Dir.path.resolveAlloc(arena, &.{
                root_dir, maybe_relative,
            });

            field.* = absolute;
        }
    }

    try server.config_manager.setConfiguration(.lsp_configuration, &new_config);
    try server.resolveConfiguration();
}

const Workspace = struct {
    uri: Uri,
    build_on_save: if (BuildOnSave.isSupportedComptime()) ?BuildOnSave else ?noreturn,

    fn init(server: *Server, uri: Uri) error{OutOfMemory}!Workspace {
        const duped_uri = try uri.dupe(server.allocator);
        errdefer duped_uri.deinit(server.allocator);

        return .{
            .uri = duped_uri,
            .build_on_save = null,
        };
    }

    fn deinit(workspace: *Workspace, allocator: std.mem.Allocator) void {
        if (workspace.build_on_save) |*build_on_save| build_on_save.deinit();
        workspace.uri.deinit(allocator);
    }

    fn refreshBuildOnSave(workspace: *Workspace, args: struct {
        server: *Server,
        /// Whether the build on save process should be restarted if it is already running.
        restart: bool,
    }) error{ Canceled, OutOfMemory }!void {
        comptime std.debug.assert(BuildOnSave.isSupportedComptime());

        const io = args.server.io;
        const gpa = args.server.allocator;
        const config_manager = args.server.config_manager;
        const config = &config_manager.config;

        const enable, const support_file_watching = if (config_manager.zig_exe) |zig_exe| switch (BuildOnSave.FileWatchSupport.check(zig_exe.version)) {
            .supported => .{ config.enable_build_on_save orelse true, true },
            .is_windows => .{ config.enable_build_on_save orelse true, false },
            // If if build on save has been explicitly enabled, fallback to the implementation with manual updates
            else => .{ config.enable_build_on_save orelse false, false },
        } else .{ false, false };

        if (workspace.build_on_save) |*build_on_save| {
            if (enable and !args.restart) return;
            log.debug("stopped Build-On-Save for '{s}'", .{workspace.uri.raw});
            build_on_save.deinit();
            workspace.build_on_save = null;
        }

        if (!enable) return;

        const zig_exe_path = config.zig_exe_path orelse return;
        const zig_lib_dir = config_manager.zig_lib_dir orelse return;

        const build_root_path = workspace.uri.toFsPath(gpa) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.UnsupportedScheme => return,
        };
        errdefer gpa.free(build_root_path);

        const build_root_handle = std.Io.Dir.cwd().openDir(io, build_root_path, .{}) catch |err| {
            log.err("failed to open workspace folder '{s}': {t}", .{ build_root_path, err });
            return;
        };
        errdefer build_root_handle.close(io);

        const build_root: std.Build.Cache.Directory = .{
            .path = build_root_path,
            .handle = build_root_handle,
        };

        std.debug.assert(workspace.build_on_save == null);
        workspace.build_on_save = BuildOnSave.init(.{
            .io = io,
            .gpa = gpa,
            .environ_map = config_manager.environ_map,
            .build_root = build_root,
            .build_on_save_args = config.build_on_save_args,
            .check_step_only = config.enable_build_on_save == null,
            .support_file_watching = support_file_watching,
            .zig_exe_path = zig_exe_path,
            .zig_lib_dir = zig_lib_dir,
            .diagnostics = &args.server.diagnostics_collection,
        }) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.AlreadyReported => return,
            else => {
                log.err("failed to initilize Build-On-Save for '{f}': {t}", .{ build_root, err });
                return;
            },
        };
    }
};

fn addWorkspace(server: *Server, uri: Uri) error{ Canceled, OutOfMemory }!void {
    try server.workspaces.ensureUnusedCapacity(server.allocator, 1);
    server.workspaces.appendAssumeCapacity(try Workspace.init(server, uri));

    if (BuildOnSave.isSupportedComptime() and
        // Don't initialize build on save until initialization finished.
        // If the client supports the `workspace/configuration` request, wait
        // until we have received workspace configuration from the server.
        (server.status == .initialized and !server.client_capabilities.supports_configuration))
    {
        try server.workspaces.items[server.workspaces.items.len - 1].refreshBuildOnSave(.{
            .server = server,
            .restart = false,
        });
    }

    const file_count = server.document_store.loadDirectoryRecursive(uri) catch |err| switch (err) {
        error.Canceled, error.OutOfMemory => |e| return e,
        error.UnsupportedScheme => return, // https://github.com/microsoft/language-server-protocol/issues/1264
        else => {
            log.err("failed to load files in workspace '{s}': {}", .{ uri.raw, err });
            return;
        },
    };

    log.info("added Workspace Folder: {s} ({d} files)", .{ uri.raw, file_count });
}

fn removeWorkspace(server: *Server, uri: Uri) void {
    for (server.workspaces.items, 0..) |workspace, i| {
        if (workspace.uri.eql(uri)) {
            var removed_workspace = server.workspaces.swapRemove(i);
            removed_workspace.deinit(server.allocator);
            log.info("removed Workspace Folder: {s}", .{uri.raw});
            break;
        }
    } else {
        log.warn("could not remove Workspace Folder: {s}", .{uri.raw});
    }
}

fn didChangeWatchedFilesHandler(server: *Server, arena: std.mem.Allocator, notification: types.workspace.did_change_watched_files.Params) Error!void {
    var updated_files: usize = 0;
    for (notification.changes) |change| {
        const uri = Uri.parse(arena, change.uri) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidParams,
        };
        const file_extension = std.Io.Dir.path.extension(uri.raw);
        if (!std.mem.eql(u8, file_extension, ".zig") and !std.mem.eql(u8, file_extension, ".zon")) continue;

        switch (change.type) {
            .Created, .Changed, .Deleted => |kind| {
                const did_update_file = try server.document_store.refreshDocumentFromFileSystem(uri, kind == .Deleted);
                updated_files += @intFromBool(did_update_file);
            },
            else => {},
        }
    }
    if (updated_files != 0) {
        log.debug("updated {d} watched file(s)", .{updated_files});
    }
}

fn didChangeWorkspaceFoldersHandler(server: *Server, arena: std.mem.Allocator, notification: types.workspace.folders.DidChangeParams) Error!void {
    for (notification.event.added) |folder| {
        const uri = Uri.parse(arena, folder.uri) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidParams,
        };
        try server.addWorkspace(uri);
    }

    for (notification.event.removed) |folder| {
        const uri = Uri.parse(arena, folder.uri) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidParams,
        };
        server.removeWorkspace(uri);
    }
}

fn didChangeConfigurationHandler(server: *Server, arena: std.mem.Allocator, notification: types.workspace.configuration.did_change.Params) Error!void {
    const settings = switch (notification.settings) {
        .null => {
            if (server.client_capabilities.supports_configuration and
                server.client_capabilities.supports_workspace_did_change_configuration_dynamic_registration)
            {
                // The client has informed us that the configuration options have
                // changed. The will request them with `workspace/configuration`.
                try server.requestConfiguration();
            }
            return;
        },
        .object => |object| blk: {
            if (server.client_capabilities.supports_configuration and
                server.client_capabilities.supports_workspace_did_change_configuration_dynamic_registration)
            {
                log.debug("Ignoring 'workspace/didChangeConfiguration' notification in favor of 'workspace/configuration'", .{});
                try server.requestConfiguration();
                return;
            }
            break :blk object.get("zls") orelse notification.settings;
        },
        else => notification.settings, // We will definitely fail to parse this
    };

    const new_config = std.json.parseFromValueLeaky(
        configuration.UnresolvedConfig,
        arena,
        settings,
        .{ .ignore_unknown_fields = true },
    ) catch |err| {
        log.err("failed to parse 'workspace/didChangeConfiguration' response: {}", .{err});
        return error.ParseError;
    };

    try server.config_manager.setConfiguration(.lsp_configuration, &new_config);
    try server.resolveConfiguration();
}

pub fn resolveConfiguration(server: *Server) error{ Canceled, OutOfMemory }!void {
    var result = try server.config_manager.resolveConfiguration(server.allocator);
    defer result.deinit(server.allocator);

    for (result.messages) |msg| {
        server.showMessage(.Error, "{s}", .{msg});
    }

    inline for (@typeInfo(Config).@"struct".field_names) |field_name| {
        if (@field(result.did_change, field_name)) {
            var runtime_known_field_name: []const u8 = ""; // avoid unnecessary function instantiations of `std.Io.Writer.print`
            runtime_known_field_name = field_name;
            const new_value = @field(server.config_manager.config, field_name);
            log.info("Set config option '{s}' to {f}", .{ runtime_known_field_name, std.json.fmt(new_value, .{}) });
        }
    }

    const new_zig_exe_path: bool = result.did_change.zig_exe_path;
    const new_zig_lib_path: bool = result.did_change.zig_lib_path;
    const new_enable_build_on_save: bool = result.did_change.enable_build_on_save;
    const new_build_on_save_args: bool = result.did_change.build_on_save_args;
    const new_force_autofix: bool = result.did_change.force_autofix;

    server.document_store.config = createDocumentStoreConfig(server.config_manager);

    if (BuildOnSave.isSupportedComptime() and
        // If the client supports the `workspace/configuration` request, defer
        // build on save initialization until after we have received workspace
        // configuration from the server
        (!server.client_capabilities.supports_configuration or server.status == .initialized))
    {
        const should_restart =
            new_zig_exe_path or
            new_zig_lib_path or
            new_enable_build_on_save or
            new_build_on_save_args;

        for (server.workspaces.items) |*workspace| {
            try workspace.refreshBuildOnSave(.{
                .server = server,
                .restart = should_restart,
            });
        }
    }

    if (DocumentStore.supports_build_system) {
        if (new_zig_exe_path or new_zig_lib_path) {
            for (server.document_store.build_files.keys()) |build_file_uri| {
                server.document_store.invalidateBuildFile(build_file_uri);
            }
        }
    }

    if (server.status == .initialized and
        (new_zig_exe_path or new_zig_lib_path) and
        server.client_capabilities.supports_publish_diagnostics)
    {
        var it: DocumentStore.HandleIterator = .{ .store = &server.document_store };
        while (it.next()) |handle| {
            if (!handle.lsp_synced) continue;
            server.generateDiagnostics(handle);
        }
    }

    // <---------------------------------------------------------->
    //  don't modify config options after here, only show messages
    // <---------------------------------------------------------->

    check: {
        if (!std.process.can_spawn) break :check;
        if (server.status != .initialized) break :check;

        // TODO there should a way to suppress this message
        if (server.config_manager.zig_exe == null) {
            server.showMessage(.Warning, "zig executable could not be found", .{});
        } else if (server.config_manager.zig_lib_dir == null) {
            server.showMessage(.Warning, "zig standard library directory could not be resolved", .{});
        }
    }

    check: {
        if (server.status != .initialized) break :check;

        const zig_exe = server.config_manager.zig_exe orelse break :check;

        if (zig_exe.supported) break :check;

        const zig_version = zig_exe.version;
        const zls_version = build_options.version;

        const zig_version_is_tagged = zig_version.pre == null;
        const zls_version_is_tagged = zls_version.pre == null;

        if (zig_version_is_tagged) {
            server.showMessage(
                .Warning,
                "ZLS '{f}' does not support Zig '{f}'. A ZLS '{}.{}' release should be used instead.",
                .{ zls_version, zig_version, zig_version.major, zig_version.minor },
            );
        } else if (zls_version_is_tagged) {
            server.showMessage(
                .Warning,
                "ZLS '{f}' should be used with a Zig '{}.{}' release but found Zig '{f}'.",
                .{ zls_version, zls_version.major, zls_version.minor, zig_version },
            );
        } else {
            server.showMessage(
                .Warning,
                "ZLS '{f}' requires at least Zig '{s}' but got Zig '{f}'. Update Zig to avoid unexpected behavior.",
                .{ zls_version, build_options.minimum_runtime_zig_version_string, zig_version },
            );
        }
    }

    if (server.config_manager.config.enable_build_on_save orelse false) {
        if (!BuildOnSave.isSupportedComptime()) {
            // This message is not very helpful but it relatively uncommon to happen anyway.
            log.info("'enable_build_on_save' is ignored because build on save is not supported by this ZLS build", .{});
        } else if (server.status == .initialized and (server.config_manager.config.zig_exe_path == null or server.config_manager.zig_lib_dir == null)) {
            log.warn("'enable_build_on_save' is ignored because Zig could not be found", .{});
        } else if (!server.client_capabilities.supports_publish_diagnostics) {
            log.warn("'enable_build_on_save' is ignored because it is not supported by {s}", .{server.client_capabilities.client_name orelse "your editor"});
        } else if (server.status == .initialized and server.config_manager.zig_exe != null) {
            switch (BuildOnSave.FileWatchSupport.check(server.config_manager.zig_exe.?.version)) {
                .supported => {},
                .is_windows => log.info("Build-On-Save cannot run in watch mode on Windows due to a regression. Rebuilts are only detected through the editor.", .{}),
                .invalid_linux_kernel_version => |*utsname_release| log.warn("Build-On-Save cannot run in watch mode because the Linux version '{s}' could not be parsed. Rebuilts are only detected through the editor.", .{std.mem.sliceTo(utsname_release, 0)}),
                .unsupported_linux_kernel_version => |kernel_version| log.warn("Build-On-Save cannot run in watch mode because it is not supported by Linux '{f}' (requires at least {f}). Rebuilts are only detected through the editor.", .{ kernel_version, BuildOnSave.FileWatchSupport.minimum_linux_version }),
            }
        }
    }

    if (new_force_autofix) {
        switch (server.autofixWorkaround()) {
            .none => {},
            .unavailable => {
                log.warn("`force_autofix` is ignored because it is not supported by {s}", .{server.client_capabilities.client_name orelse "your editor"});
            },
            .on_save, .will_save_wait_until => |workaround| {
                log.info("Autofix workaround enabled: '{t}'", .{workaround});
            },
        }
    }
}

fn createDocumentStoreConfig(config_manager: *const configuration.Manager) DocumentStore.Config {
    return .{
        .environ_map = config_manager.environ_map,
        .zig_exe_path = config_manager.config.zig_exe_path,
        .zig_lib_dir = config_manager.zig_lib_dir,
        .zig_cache_dir = config_manager.zig_cache_dir,
        .builtin_path = config_manager.config.builtin_path,
        .global_cache_dir = config_manager.global_cache_dir,
        .preopens = config_manager.preopens,
    };
}

fn openDocumentHandler(server: *Server, arena: std.mem.Allocator, notification: types.TextDocument.DidOpenParams) Error!void {
    if (notification.textDocument.text.len > std.zig.max_src_size) {
        log.err("open document '{s}' failed: text size ({d}) is above maximum length ({d})", .{
            notification.textDocument.uri,
            notification.textDocument.text.len,
            std.zig.max_src_size,
        });
        return error.InternalError;
    }

    const document_uri = Uri.parse(arena, notification.textDocument.uri) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidParams,
    };
    try server.document_store.openLspSyncedDocument(document_uri, notification.textDocument.text);
    server.generateDiagnostics(server.document_store.getHandle(document_uri).?);
}

fn changeDocumentHandler(server: *Server, arena: std.mem.Allocator, notification: types.TextDocument.DidChangeParams) Error!void {
    if (notification.contentChanges.len == 0) return;
    const document_uri = Uri.parse(arena, notification.textDocument.uri) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidParams,
    };
    const handle = server.document_store.getHandle(document_uri) orelse return;

    const new_text = try diff.applyContentChanges(server.allocator, handle.tree.source, notification.contentChanges, server.offset_encoding);

    if (new_text.len > std.zig.max_src_size) {
        log.err("change document '{s}' failed: text size ({d}) is above maximum length ({d})", .{
            document_uri.raw,
            new_text.len,
            std.zig.max_src_size,
        });
        server.allocator.free(new_text);
        return error.InternalError;
    }

    try server.document_store.refreshLspSyncedDocument(handle.uri, new_text);
    server.generateDiagnostics(handle);
}

fn saveDocumentHandler(server: *Server, arena: std.mem.Allocator, notification: types.TextDocument.DidSaveParams) Error!void {
    const document_uri = Uri.parse(arena, notification.textDocument.uri) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidParams,
    };

    if (DocumentStore.supports_build_system and DocumentStore.isBuildFile(document_uri)) {
        server.document_store.invalidateBuildFile(document_uri);
    }

    if (server.autofixWorkaround() == .on_save) {
        const handle = server.document_store.getHandle(document_uri) orelse return;
        var text_edits = try server.autofix(arena, handle);

        var workspace_edit: types.WorkspaceEdit = .{ .changes = .{} };
        try workspace_edit.changes.?.map.putNoClobber(arena, document_uri.raw, try text_edits.toOwnedSlice(arena));

        try server.sendMessageToClient(lsp.TypedJsonRPCRequest(types.workspace.apply_workspace_edit.Params), .{
            .id = .{ .string = "apply_edit" },
            .method = "workspace/applyEdit",
            .params = .{
                .label = "autofix",
                .edit = workspace_edit,
            },
        });
    }

    for (server.workspaces.items) |*workspace| {
        if (workspace.build_on_save) |*build_on_save| {
            build_on_save.sendManualWatchUpdate();
        }
    }
}

fn closeDocumentHandler(server: *Server, arena: std.mem.Allocator, notification: types.TextDocument.DidCloseParams) Error!void {
    const document_uri = Uri.parse(arena, notification.textDocument.uri) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidParams,
    };
    server.document_store.closeLspSyncedDocument(document_uri);

    if (server.client_capabilities.supports_publish_diagnostics) {
        server.diagnostics_collection.clearSingleDocumentDiagnostics(document_uri);
        server.diagnostics_collection.publishDiagnostics() catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => log.err("failed to publish diagnostics: {}", .{err}),
        };
    }
}

fn willSaveWaitUntilHandler(server: *Server, arena: std.mem.Allocator, request: types.TextDocument.WillSaveParams) Error!?[]types.TextEdit {
    if (server.autofixWorkaround() != .will_save_wait_until) return null;

    switch (request.reason) {
        .Manual => {},
        .AfterDelay,
        .FocusOut,
        => return null,
        _ => return null,
    }

    const document_uri = Uri.parse(arena, request.textDocument.uri) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidParams,
    };
    const handle = server.document_store.getHandle(document_uri) orelse return null;

    var text_edits = try server.autofix(arena, handle);

    return try text_edits.toOwnedSlice(arena);
}

fn formattingHandler(server: *Server, arena: std.mem.Allocator, request: types.document_formatting.Params) Error!?[]types.TextEdit {
    const document_uri = Uri.parse(arena, request.textDocument.uri) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidParams,
    };
    const handle = server.document_store.getHandle(document_uri) orelse return null;

    if (handle.tree.errors.len != 0) return null;

    const formatted = try handle.tree.renderAlloc(arena);

    if (std.mem.eql(u8, handle.tree.source, formatted)) return null;

    const text_edits = try diff.edits(server.io, arena, handle.tree.source, formatted, server.offset_encoding);
    return text_edits.items;
}

const HandledRequestParams = union(enum) {
    initialize: types.InitializeParams,
    shutdown,
    @"textDocument/willSaveWaitUntil": types.TextDocument.WillSaveParams,
    @"textDocument/semanticTokens/full": types.semantic_tokens.Params,
    @"textDocument/semanticTokens/range": types.semantic_tokens.Params.Range,
    @"textDocument/inlayHint": types.InlayHint.Params,
    @"textDocument/completion": types.completion.Params,
    @"textDocument/signatureHelp": types.SignatureHelp.Params,
    @"textDocument/definition": types.Definition.Params,
    @"textDocument/typeDefinition": types.type_definition.Params,
    @"textDocument/declaration": types.declaration.Params,
    @"textDocument/hover": types.Hover.Params,
    @"textDocument/documentSymbol": types.DocumentSymbol.Params,
    @"textDocument/formatting": types.document_formatting.Params,
    @"textDocument/rename": types.rename.Params,
    @"textDocument/prepareRename": types.prepare_rename.Params,
    @"textDocument/references": types.reference.Params,
    @"textDocument/documentHighlight": types.DocumentHighlight.Params,
    @"textDocument/codeAction": types.CodeAction.Params,
    @"textDocument/foldingRange": types.FoldingRange.Params,
    @"textDocument/selectionRange": types.SelectionRange.Params,
    @"workspace/symbol": types.workspace.Symbol.Params,
    other: lsp.MethodWithParams,
};

const HandledNotificationParams = union(enum) {
    initialized: types.InitializedParams,
    exit,
    @"textDocument/didOpen": types.TextDocument.DidOpenParams,
    @"textDocument/didChange": types.TextDocument.DidChangeParams,
    @"textDocument/didSave": types.TextDocument.DidSaveParams,
    @"textDocument/didClose": types.TextDocument.DidCloseParams,
    @"workspace/didChangeWatchedFiles": types.workspace.did_change_watched_files.Params,
    @"workspace/didChangeWorkspaceFolders": types.workspace.folders.DidChangeParams,
    @"workspace/didChangeConfiguration": types.workspace.configuration.did_change.Params,
    @"$/cancelRequest": types.CancelParams,
    other: lsp.MethodWithParams,
};

const Message = lsp.Message(HandledRequestParams, HandledNotificationParams, .{});

const Response = struct {
    /// The request id.
    ///
    /// It must be the same as the value of the `id` member in the `Request` object.
    /// If there was an error in detecting the id in the `Request` object (e.g. `Error.Code.parse_error`/`Error.Code.invalid_request`), it must be `null`.
    id: ?lsp.JsonRPCMessage.ID,
    result_or_error: union(enum) {
        /// The result of a request.
        result: ?Result,
        /// The error object in case a request fails.
        @"error": lsp.JsonRPCMessage.Response.Error,
    },

    const Result = union(enum) {
        initialize: lsp.ResultType("initialize"),
        shutdown: lsp.ResultType("shutdown"),
        @"textDocument/willSaveWaitUntil": lsp.ResultType("textDocument/willSaveWaitUntil"),
        @"textDocument/semanticTokens/full": lsp.ResultType("textDocument/semanticTokens/full"),
        @"textDocument/semanticTokens/range": lsp.ResultType("textDocument/semanticTokens/range"),
        @"textDocument/inlayHint": lsp.ResultType("textDocument/inlayHint"),
        @"textDocument/completion": lsp.ResultType("textDocument/completion"),
        @"textDocument/signatureHelp": lsp.ResultType("textDocument/signatureHelp"),
        @"textDocument/definition": lsp.ResultType("textDocument/definition"),
        @"textDocument/typeDefinition": lsp.ResultType("textDocument/typeDefinition"),
        @"textDocument/declaration": lsp.ResultType("textDocument/declaration"),
        @"textDocument/hover": lsp.ResultType("textDocument/hover"),
        @"textDocument/documentSymbol": lsp.ResultType("textDocument/documentSymbol"),
        @"textDocument/formatting": lsp.ResultType("textDocument/formatting"),
        @"textDocument/rename": lsp.ResultType("textDocument/rename"),
        @"textDocument/prepareRename": lsp.ResultType("textDocument/prepareRename"),
        @"textDocument/references": lsp.ResultType("textDocument/references"),
        @"textDocument/documentHighlight": lsp.ResultType("textDocument/documentHighlight"),
        @"textDocument/codeAction": lsp.ResultType("textDocument/codeAction"),
        @"textDocument/foldingRange": lsp.ResultType("textDocument/foldingRange"),
        @"textDocument/selectionRange": lsp.ResultType("textDocument/selectionRange"),
        @"workspace/symbol": lsp.ResultType("workspace/symbol"),
    };

    pub fn jsonStringify(response: Response, stream: anytype) @TypeOf(stream.*).Error!void {
        try stream.beginObject();

        try stream.objectField("jsonrpc");
        try stream.write("2.0");

        if (response.id) |id| {
            try stream.objectField("id");
            try stream.write(id);
        } else if (stream.options.emit_null_optional_fields) {
            try stream.objectField("id");
            try stream.write(null);
        }

        switch (response.result_or_error) {
            .result => |opt_result| {
                if (opt_result) |result| {
                    switch (result) {
                        inline else => |res| {
                            try stream.objectField("result");
                            if (@TypeOf(res) == void or @TypeOf(res) == ?void) {
                                try stream.write(null);
                            } else {
                                try stream.write(res);
                            }
                        },
                    }
                } else {
                    try stream.objectField("result");
                    try stream.write(null);
                }
            },
            .@"error" => |err| {
                try stream.objectField("error");
                try stream.write(err);
            },
        }

        try stream.endObject();
    }
};

fn isBlockingMessage(msg: Message) bool {
    switch (msg) {
        .request => |request| switch (request.params) {
            .initialize,
            .shutdown,
            => return true,
            .@"textDocument/willSaveWaitUntil",
            .@"textDocument/semanticTokens/full",
            .@"textDocument/semanticTokens/range",
            .@"textDocument/inlayHint",
            .@"textDocument/completion",
            .@"textDocument/signatureHelp",
            .@"textDocument/definition",
            .@"textDocument/typeDefinition",
            .@"textDocument/declaration",
            .@"textDocument/hover",
            .@"textDocument/documentSymbol",
            .@"textDocument/formatting",
            .@"textDocument/rename",
            .@"textDocument/prepareRename",
            .@"textDocument/references",
            .@"textDocument/documentHighlight",
            .@"textDocument/codeAction",
            .@"textDocument/foldingRange",
            .@"textDocument/selectionRange",
            .@"workspace/symbol",
            => return false,
            .other => return false,
        },
        .notification => |notification| switch (notification.params) {
            .initialized,
            .exit,
            .@"textDocument/didOpen",
            .@"textDocument/didChange",
            .@"textDocument/didSave",
            .@"textDocument/didClose",
            .@"workspace/didChangeWatchedFiles",
            .@"workspace/didChangeWorkspaceFolders",
            .@"workspace/didChangeConfiguration",
            .@"$/cancelRequest",
            => return true,
            .other => return false,
        },
        .response => return true,
    }
}

pub const CreateOptions = struct {
    /// An implementation that doesn't support `concurrent` is permitted but will not be able to provide some features like build on save.
    io: std.Io,
    /// Must be thread-safe unless the ZLS module is in single_threaded mode or the Io implementation has no parallelism.
    allocator: std.mem.Allocator,
    config_manager: *configuration.Manager,
};

pub fn create(options: CreateOptions) std.mem.Allocator.Error!*Server {
    const tracy_zone = tracy.trace(@src());
    defer tracy_zone.end();

    const io = options.io;
    const allocator = options.allocator;

    const server = try allocator.create(Server);
    errdefer allocator.destroy(server);

    server.* = .{
        .io = io,
        .allocator = allocator,
        .config_manager = options.config_manager,
        .document_store = .{
            .io = io,
            .allocator = allocator,
            .config = undefined, // set below
            .diagnostics_collection = &server.diagnostics_collection,
        },
        .transport = null, // set below
        .diagnostics_collection = .{
            .io = io,
            .allocator = allocator,
        },
        .ip = undefined, // set below
    };
    server.document_store.config = createDocumentStoreConfig(server.config_manager);

    server.ip = try InternPool.init(io, allocator);
    errdefer server.ip.deinit(allocator);

    return server;
}

pub fn destroy(server: *Server) void {
    server.wait_group.cancel(server.io);
    server.document_store.deinit();
    server.ip.deinit(server.allocator);
    for (server.workspaces.items) |*workspace| workspace.deinit(server.allocator);
    server.workspaces.deinit(server.allocator);
    server.diagnostics_collection.deinit();
    server.client_capabilities.deinit(server.allocator);
    for (server.pending_show_messages.items) |params| server.allocator.free(params.message);
    server.pending_show_messages.deinit(server.allocator);
    server.allocator.destroy(server);
}

pub fn keepRunning(server: *const Server) bool {
    switch (server.status) {
        .exiting_success, .exiting_failure => return false,
        else => return true,
    }
}

pub fn sendJsonMessageSync(server: *Server, json_message: []const u8) Error!?Parsed(Response) {
    const parsed_message = Message.parseFromSlice(
        server.allocator,
        json_message,
        .{ .ignore_unknown_fields = true, .max_value_len = null, .allocate = .alloc_always },
    ) catch return error.ParseError;
    return try server.processMessage(.{ .arena = parsed_message.arena.state, .message = parsed_message.value });
}

pub fn sendRequestSync(server: *Server, arena: std.mem.Allocator, comptime method: []const u8, params: lsp.ParamsType(method)) Error!lsp.ResultType(method) {
    comptime std.debug.assert(lsp.isRequestMethod(method));
    const tracy_zone = tracy.traceNamed(@src(), "sendRequestSync(" ++ method ++ ")");
    defer tracy_zone.end();
    tracy_zone.setName(method);

    const Params = std.meta.Tag(HandledRequestParams);
    if (!@hasField(Params, method)) return null;

    return switch (@field(Params, method)) {
        .initialize => try server.initializeHandler(arena, params),
        .shutdown => try server.shutdownHandler(arena, params),
        .@"textDocument/willSaveWaitUntil" => try server.willSaveWaitUntilHandler(arena, params),
        .@"textDocument/semanticTokens/full" => try @import("features/semantic_tokens.zig").@"textDocument/semanticTokens/full"(server, arena, params),
        .@"textDocument/semanticTokens/range" => try @import("features/semantic_tokens.zig").@"textDocument/semanticTokens/range"(server, arena, params),
        .@"textDocument/inlayHint" => try @import("features/inlay_hints.zig").@"textDocument/inlayHint"(server, arena, params),
        .@"textDocument/completion" => try @import("features/completions.zig").@"textDocument/completion"(server, arena, params),
        .@"textDocument/signatureHelp" => try @import("features/signature_help.zig").@"textDocument/signatureHelp"(server, arena, params),
        .@"textDocument/definition" => try @import("features/goto.zig").@"textDocument/definition"(server, arena, params),
        .@"textDocument/typeDefinition" => try @import("features/goto.zig").@"textDocument/typeDefinition"(server, arena, params),
        .@"textDocument/declaration" => try @import("features/goto.zig").@"textDocument/declaration"(server, arena, params),
        .@"textDocument/hover" => try @import("features/hover.zig").@"textDocument/hover"(server, arena, params),
        .@"textDocument/documentSymbol" => try @import("features/document_symbol.zig").@"textDocument/documentSymbol"(server, arena, params),
        .@"textDocument/formatting" => try server.formattingHandler(arena, params),
        .@"textDocument/rename" => try @import("features/references.zig").@"textDocument/rename"(server, arena, params),
        .@"textDocument/prepareRename" => try @import("features/references.zig").@"textDocument/prepareRename"(server, arena, params),
        .@"textDocument/references" => try @import("features/references.zig").@"textDocument/references"(server, arena, params),
        .@"textDocument/documentHighlight" => try @import("features/references.zig").@"textDocument/documentHighlight"(server, arena, params),
        .@"textDocument/codeAction" => try @import("features/code_actions.zig").@"textDocument/codeAction"(server, arena, params),
        .@"textDocument/foldingRange" => try @import("features/folding_range.zig").@"textDocument/foldingRange"(server, arena, params),
        .@"textDocument/selectionRange" => try @import("features/selection_range.zig").@"textDocument/selectionRange"(server, arena, params),
        .@"workspace/symbol" => try @import("features/workspace_symbols.zig").@"workspace/symbol"(server, arena, params),
        .other => return null,
    };
}

pub fn sendNotificationSync(server: *Server, arena: std.mem.Allocator, comptime method: []const u8, params: lsp.ParamsType(method)) Error!void {
    comptime std.debug.assert(lsp.isNotificationMethod(method));
    const tracy_zone = tracy.traceNamed(@src(), "sendNotificationSync(" ++ method ++ ")");
    defer tracy_zone.end();
    tracy_zone.setName(method);

    const Params = std.meta.Tag(HandledNotificationParams);
    if (!@hasField(Params, method)) return;

    return switch (@field(Params, method)) {
        .initialized => try server.initializedHandler(arena, params),
        .exit => try server.exitHandler(arena, params),
        .@"textDocument/didOpen" => try server.openDocumentHandler(arena, params),
        .@"textDocument/didChange" => try server.changeDocumentHandler(arena, params),
        .@"textDocument/didSave" => try server.saveDocumentHandler(arena, params),
        .@"textDocument/didClose" => try server.closeDocumentHandler(arena, params),
        .@"workspace/didChangeWatchedFiles" => try server.didChangeWatchedFilesHandler(arena, params),
        .@"workspace/didChangeWorkspaceFolders" => try server.didChangeWorkspaceFoldersHandler(arena, params),
        .@"workspace/didChangeConfiguration" => try server.didChangeConfigurationHandler(arena, params),
        .@"$/cancelRequest" => {},
        .other => {},
    };
}

pub fn sendMessageSync(server: *Server, arena: std.mem.Allocator, comptime method: []const u8, params: lsp.ParamsType(method)) Error!lsp.ResultType(method) {
    comptime std.debug.assert(lsp.isRequestMethod(method) or lsp.isNotificationMethod(method));

    if (comptime lsp.isRequestMethod(method)) {
        return try server.sendRequestSync(arena, method, params);
    } else if (comptime lsp.isNotificationMethod(method)) {
        return try server.sendNotificationSync(arena, method, params);
    } else comptime unreachable;
}

const Scheduler = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    select: std.Io.Select(Task),
    async_tasks: std.ArrayList(AsyncTask),
    pending_messages: std.ArrayList(IncomingMessage),
    pending_error: ?(std.Io.Reader.Error || lsp.BaseProtocolHeader.ParseError) = null,

    async_tasks_mutex: std.Io.Mutex = .init,

    writer_mutex: std.Io.Mutex = .init,
    writer: ?*std.Io.Writer = null,

    const AsyncTask = struct {
        id: ?lsp.JsonRPCMessage.ID,
        future: std.Io.Future(void),

        fn await(task: *AsyncTask, io: std.Io) void {
            task.future.await(io);
        }

        fn cancel(task: *AsyncTask, io: std.Io) void {
            task.future.cancel(io);
        }
    };

    const Task = union(enum) {
        incoming_message: IncomingMessageError!IncomingMessage,
        outgoing_message: OutgoingMessageError!void,
        processed_blocking_message: Error!void,
    };

    const IncomingMessage = Parsed(Message);

    const OutgoingMessageError = std.Io.Writer.Error || std.mem.Allocator.Error;
    const IncomingMessageError = std.Io.Reader.Error || std.mem.Allocator.Error || lsp.BaseProtocolHeader.ParseError || std.json.ParseError(std.json.Scanner);

    fn init(
        io: std.Io,
        gpa: std.mem.Allocator,
        select_task_buffer: []Task,
        async_task_buffer: []AsyncTask,
        pending_message_buffer: []IncomingMessage,
    ) Scheduler {
        return .{
            .io = io,
            .gpa = gpa,
            .select = .init(io, select_task_buffer),
            .async_tasks = .initBuffer(async_task_buffer),
            .pending_messages = .initBuffer(pending_message_buffer),
        };
    }

    fn deinit(s: *Scheduler) void {
        const io = s.io;
        const gpa = s.gpa;

        while (s.select.cancel()) |result| switch (result) {
            .incoming_message => |msg_or_err| (msg_or_err catch continue).deinit(gpa),
            .outgoing_message => |void_or_err| void_or_err catch continue,
            .processed_blocking_message => |msg_or_err| msg_or_err catch continue,
        };

        for (s.async_tasks.items) |*task| task.cancel(io);
        for (s.pending_messages.items) |msg| msg.deinit(gpa);
    }

    fn queueMessageRead(s: *Scheduler, reader: *std.Io.Reader) void {
        std.debug.assert(s.pending_messages.items.len < s.pending_messages.capacity);
        std.debug.assert(s.pending_error == null);
        s.select.async(.incoming_message, readMessage, .{ reader, s.gpa });
    }

    fn queueBlockingMessage(s: *Scheduler, server: *Server, message: IncomingMessage) void {
        s.select.async(.processed_blocking_message, processBlockingTask, .{ s, server, message });
    }

    fn queueAsyncTask(s: *Scheduler, server: *Server, message: IncomingMessage) std.Io.Cancelable!void {
        const io = s.io;
        const task = s.async_tasks.addOneBounded() catch task: {
            const last_task = s.async_tasks.lastPtr().?;
            last_task.await(io);
            _ = s.async_tasks.pop().?;
            break :task s.async_tasks.addOneAssumeCapacity();
        };
        const id = messageId(message.value);
        task.* = .{
            .id = id,
            .future = io.async(processAsyncTask, .{ s, server, message, id }),
        };
    }

    fn cancelAsyncTask(s: *Scheduler, target_id: lsp.JsonRPCMessage.ID) void {
        const tracy_zone = tracy.trace(@src());
        defer tracy_zone.end();

        tracy_zone.addTextFmt("id={f}", .{std.json.fmt(target_id, .{})});

        const io = s.io;
        var task: Scheduler.AsyncTask = for (s.async_tasks.items, 0..) |*task, i| {
            const task_id = task.id orelse continue;
            if (!task_id.eql(target_id)) continue;
            s.async_tasks_mutex.lockUncancelable(io);
            defer s.async_tasks_mutex.unlock(io);
            break s.async_tasks.orderedRemove(i);
        } else return;
        task.cancel(io);
    }

    fn readMessage(reader: *std.Io.Reader, allocator: std.mem.Allocator) IncomingMessageError!IncomingMessage {
        const header: lsp.BaseProtocolHeader = try .parse(reader);

        const json_message = blk: {
            const tracy_zone = tracy.traceNamed(@src(), "lsp.readJsonMessage");
            defer tracy_zone.end();
            const json_message = try reader.readAllocAll(allocator, header.content_length);
            tracy_zone.addText(json_message[0..@min(json_message.len, 32766)]);
            break :blk json_message;
        };
        defer allocator.free(json_message);

        var arena_allocator: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena_allocator.deinit();

        const message = blk: {
            const tracy_zone = tracy.traceNamed(@src(), "Message.parseFromSliceLeaky");
            defer tracy_zone.end();
            break :blk try Message.parseFromSliceLeaky(
                arena_allocator.allocator(),
                json_message,
                .{ .ignore_unknown_fields = true, .max_value_len = null, .allocate = .alloc_always },
            );
        };
        // std.debug.print("incoming: {f}\n", .{fmtMessage(message)});

        return .{
            .arena = arena_allocator.state,
            .value = message,
        };
    }

    fn processAsyncTask(s: *Scheduler, server: *Server, message: IncomingMessage, id: ?lsp.JsonRPCMessage.ID) void {
        if (processMessage(server, message)) |opt_response| {
            s.sendResponseToClient(opt_response orelse return);
        } else |err| {
            s.sendErrorToClient(id, .{
                .code = convertError(err) catch @fromBackingInt(@backingInt(lsp.types.LSPErrorCodes.RequestCancelled)),
                .message = @errorName(err),
            });
        }
    }

    fn processBlockingTask(s: *Scheduler, server: *Server, message: IncomingMessage) std.Io.Cancelable!void {
        const io = s.io;
        const gpa = s.gpa;

        while (true) {
            s.async_tasks_mutex.lockUncancelable(io);
            defer s.async_tasks_mutex.unlock(io);
            var task = s.async_tasks.pop() orelse break;
            task.await(io);
        }
        try server.wait_group.await(io);

        if (server.processMessage(message)) |opt_response| {
            s.sendResponseToClient(opt_response orelse return);
        } else |err| {
            message.deinit(gpa);
            s.sendErrorToClient(messageId(message.value), .{
                .code = try convertError(err),
                .message = @errorName(err),
            });
        }
    }

    fn sendResponseToClient(s: *Scheduler, message: Parsed(Response)) void {
        const func = struct {
            fn func(scheduler: *Scheduler, writer: *std.Io.Writer, msg: Parsed(Response)) OutgoingMessageError!void {
                const tracy_zone = tracy.traceNamed(@src(), "sendResponseToClient");
                defer tracy_zone.end();

                const io = scheduler.io;
                const gpa = scheduler.gpa;
                var arena_allocator = msg.arena.promote(gpa);
                defer arena_allocator.deinit();
                const arena = arena_allocator.allocator();

                const json_message = try std.json.Stringify.valueAlloc(
                    arena,
                    msg.value,
                    .{ .emit_null_optional_fields = false },
                );
                const old_cancel_protect = io.swapCancelProtection(.blocked);
                defer _ = io.swapCancelProtection(old_cancel_protect);
                scheduler.writer_mutex.lockUncancelable(io);
                defer scheduler.writer_mutex.unlock(io);
                try lsp.writeJsonMessage(writer, json_message);
                // std.debug.print("outgoing: id={f} data={}\n", .{ std.json.fmt(msg.value.id, .{}), msg.value.result_or_error });
                try writer.flush();
            }
        }.func;
        const writer = s.writer orelse {
            message.deinit(s.gpa);
            return;
        };
        s.select.async(
            .outgoing_message,
            func,
            .{ s, writer, message },
        );
    }

    fn sendErrorToClient(
        s: *Scheduler,
        id: ?lsp.JsonRPCMessage.ID,
        err: lsp.JsonRPCMessage.Response.Error,
    ) void {
        s.sendResponseToClient(.{
            .arena = .init,
            .value = .{ .id = id, .result_or_error = .{ .@"error" = err } },
        });
    }
};

pub const LoopError = std.mem.Allocator.Error ||
    std.Io.Cancelable ||
    std.Io.Reader.Error ||
    std.Io.Writer.Error ||
    lsp.BaseProtocolHeader.ParseError;

pub const LoopOptions = struct {
    reader: *std.Io.Reader,
    writer: ?*std.Io.Writer,
};

/// The main loop of ZLS
pub fn loop(server: *Server, options: LoopOptions) LoopError!void {
    const io = server.io;
    const gpa = server.allocator;

    var transport: @import("Transport.zig") = undefined;
    if (options.writer) |writer| {
        transport = .{ .writer = writer };
        server.transport = &transport;
    }

    // This checks assumes that the io implementation is `std.Io.Threaded`. `std.Io.Evented` should support concurrency in single threaded mode.
    if (zig_builtin.single_threaded) {
        @compileError("TODO");
    }

    var select_task_buffer: [8]Scheduler.Task = undefined;
    var async_task_buffer: [8]Scheduler.AsyncTask = undefined;
    var pending_message_buffer: [16]Scheduler.IncomingMessage = undefined;

    var scheduler: Scheduler = .init(
        io,
        gpa,
        &select_task_buffer,
        &async_task_buffer,
        &pending_message_buffer,
    );
    defer scheduler.deinit();

    scheduler.writer = options.writer;

    scheduler.queueMessageRead(options.reader);

    var blocking_message: ?struct { id: ?lsp.JsonRPCMessage.ID } = null;

    while (true) switch (try scheduler.select.await()) {
        .incoming_message => |msg_or_err| {
            std.debug.assert(server.keepRunning());
            std.debug.assert(scheduler.pending_error == null);

            const parsed_message: Scheduler.IncomingMessage = msg_or_err catch |err| switch (err) {
                error.ReadFailed,
                error.EndOfStream,
                error.OversizedMessage,
                error.OversizedHeaderField,
                error.MissingContentLength,
                error.DuplicateContentLength,
                error.InvalidContentLength,
                error.InvalidHeaderField,
                => |unrecoverable_err| {
                    scheduler.pending_error = unrecoverable_err;
                    if (blocking_message != null) continue;
                    if (scheduler.async_tasks.items.len > 0) @panic("TODO: await tasks then return error");
                    return unrecoverable_err;
                },
                else => |recoverable_err| {
                    const response_error: lsp.JsonRPCMessage.Response.Error = switch (recoverable_err) {
                        error.OutOfMemory => .{ .code = .internal_error, .message = "out of memory" },
                        else => |parse_err| .{ .code = .parse_error, .message = @errorName(parse_err) },
                    };
                    scheduler.sendErrorToClient(null, response_error);
                    scheduler.queueMessageRead(options.reader);
                    continue;
                },
            };
            errdefer parsed_message.deinit(gpa);

            const incoming_message = parsed_message.value;

            const is_exit = incoming_message == .notification and incoming_message.notification.params == .exit;
            const is_cancel = incoming_message == .notification and incoming_message.notification.params == .@"$/cancelRequest";

            if (is_cancel) {
                const target_id = incoming_message.notification.params.@"$/cancelRequest".id;
                scheduler.cancelAsyncTask(target_id);
                parsed_message.deinit(gpa);
                scheduler.queueMessageRead(options.reader);
                continue;
            }

            if (blocking_message != null) {
                // Buffer the incoming message until the blocking message has been processed
                scheduler.pending_messages.appendAssumeCapacity(parsed_message);
                if (scheduler.pending_messages.items.len < scheduler.pending_messages.capacity) {
                    scheduler.queueMessageRead(options.reader);
                } else {
                    // Do not schedule a message read until the blocking
                    // message has been processed because there would be no
                    // buffer space to store the message.
                }
                continue;
            } else {
                std.debug.assert(scheduler.pending_messages.items.len == 0);
            }

            if (is_exit) {
                try scheduler.processBlockingTask(server, parsed_message);
                std.debug.assert(!server.keepRunning());
                return;
            }

            if (isBlockingMessage(incoming_message)) {
                scheduler.queueBlockingMessage(server, parsed_message);
                blocking_message = .{
                    .id = messageId(incoming_message),
                };
            } else {
                try scheduler.queueAsyncTask(server, parsed_message);
            }

            scheduler.queueMessageRead(options.reader);
            std.debug.assert(server.keepRunning());
        },
        .processed_blocking_message => |maybe_err| {
            std.debug.assert(server.keepRunning());
            std.debug.assert(blocking_message != null);

            const blocking_message_id = blocking_message.?.id;
            blocking_message = null;

            maybe_err catch |err| {
                scheduler.sendErrorToClient(blocking_message_id, .{
                    .code = try convertError(err),
                    .message = @errorName(err),
                });
            };

            const pending_message_stalled = scheduler.pending_messages.items.len == scheduler.pending_messages.capacity;

            // TODO
            // - remove repeated `orderedRemove` calls
            while (scheduler.pending_messages.items.len > 0) {
                const parsed_message = scheduler.pending_messages.orderedRemove(0);
                const incoming_message = parsed_message.value;

                const is_exit = incoming_message == .notification and incoming_message.notification.params == .exit;
                const is_cancel = incoming_message == .notification and incoming_message.notification.params == .@"$/cancelRequest";

                std.debug.assert(!is_cancel);
                if (is_exit) {
                    try scheduler.processBlockingTask(server, parsed_message);
                    std.debug.assert(!server.keepRunning());
                    return;
                }

                if (isBlockingMessage(incoming_message)) {
                    scheduler.queueBlockingMessage(server, parsed_message);
                    blocking_message = .{
                        .id = messageId(incoming_message),
                    };
                    break;
                } else {
                    try scheduler.queueAsyncTask(server, parsed_message);
                }
            }

            if (scheduler.pending_error) |err| return err;

            if (pending_message_stalled) {
                // The buffer space for incoming messages had filled up so a
                // message read needs to be scheduled again
                scheduler.queueMessageRead(options.reader);
            } else {
                // A message read has already been scheduled
            }
        },
        .outgoing_message => |void_or_err| try void_or_err,
    };
    comptime unreachable;
}

pub fn Parsed(comptime T: type) type {
    return struct {
        arena: std.heap.ArenaAllocator.State,
        value: T,

        pub fn deinit(parsed: @This(), child_allocator: std.mem.Allocator) void {
            parsed.arena.promote(child_allocator).deinit();
        }
    };
}

fn processMessage(server: *Server, incoming_message: Scheduler.IncomingMessage) Error!?Parsed(Response) {
    const tracy_zone = tracy.trace(@src());
    defer tracy_zone.end();

    errdefer tracy_zone.setColor(0xFF0000);

    var arena_allocator = incoming_message.arena.promote(server.allocator);
    errdefer arena_allocator.deinit();
    const arena = arena_allocator.allocator();

    // std.debug.print("processMessage start: {f}\n", .{fmtMessage(incoming_message.value)});

    const message = incoming_message.value;

    if (server.validateMessage(message)) |response_error| {
        return .{
            .arena = incoming_message.arena,
            .value = .{
                .id = messageId(message),
                .result_or_error = .{ .@"error" = response_error },
            },
        };
    }

    switch (message) {
        .request => |request| {
            const result: ?Response.Result = switch (request.params) {
                .other => null,
                inline else => |params, method| @unionInit(Response.Result, @tagName(method), try server.sendRequestSync(arena, @tagName(method), params)),
            };
            try server.io.checkCancel();
            // std.debug.print("processMessage end: {f}\n", .{fmtMessage(incoming_message.value)});
            return .{
                .arena = arena_allocator.state,
                .value = .{
                    .id = request.id,
                    .result_or_error = .{ .result = result },
                },
            };
        },
        .notification => |notification| switch (notification.params) {
            .other => {},
            inline else => |params, method| try server.sendNotificationSync(arena, @tagName(method), params),
        },
        .response => |response| try server.handleResponse(response),
    }
    try server.io.checkCancel();
    // std.debug.print("processMessage end: {f} (no response)\n", .{fmtMessage(incoming_message.value)});
    arena_allocator.deinit();
    return null;
}

fn validateMessage(server: *const Server, message: Message) ?lsp.JsonRPCMessage.Response.Error {
    const tracy_zone = tracy.trace(@src());
    defer tracy_zone.end();

    const method = switch (message) {
        .request => |request| switch (request.params) {
            .other => |info| info.method,
            else => @tagName(request.params),
        },
        .notification => |notification| switch (notification.params) {
            .other => |info| info.method,
            else => @tagName(notification.params),
        },
        .response => return null, // validation happens in `handleResponse`
    };

    // https://microsoft.github.io/language-server-protocol/specifications/lsp/3.17/specification/#dollarRequests
    if (message == .request and std.mem.startsWith(u8, method, "$/")) {
        return .{
            .code = @fromBackingInt(@backingInt(lsp.types.ErrorCodes.MethodNotFound)),
            .message = "Invalid request starting with '$/'",
        };
    }

    switch (server.status) {
        .uninitialized => {
            if (std.mem.eql(u8, method, "initialize")) return null;
            if (std.mem.eql(u8, method, "exit")) return null;

            return .{
                .code = @fromBackingInt(@backingInt(lsp.types.ErrorCodes.ServerNotInitialized)),
                .message = "server received a request before being initialized",
            };
        },
        .initializing => {
            if (std.mem.eql(u8, method, "initialized")) return null;
            if (std.mem.eql(u8, method, "$/progress")) return null;

            return .{
                .code = @fromBackingInt(@backingInt(lsp.types.ErrorCodes.InvalidRequest)),
                .message = "server received a request during initialization",
            };
        },
        .initialized => return null,
        .shutdown => {
            if (std.mem.eql(u8, method, "exit")) return null;

            return .{
                .code = @fromBackingInt(@backingInt(lsp.types.ErrorCodes.InvalidRequest)),
                .message = "server received a request after shutdown",
            };
        },
        .exiting_success,
        .exiting_failure,
        => unreachable,
    }
}

fn handleResponse(server: *Server, response: lsp.JsonRPCMessage.Response) Error!void {
    const tracy_zone = tracy.trace(@src());
    defer tracy_zone.end();

    if (response.id == null) {
        log.warn("received response from client without id!", .{});
        return;
    }

    const id: []const u8 = switch (response.id.?) {
        .string => |id| id,
        .number => |id| {
            log.warn("received response from client with id '{d}' that has no handler!", .{id});
            return;
        },
    };

    const result = switch (response.result_or_error) {
        .result => |result| result,
        .@"error" => |err| {
            log.err("Error response for '{s}': {}, {s}", .{ id, err.code, err.message });
            if (std.mem.eql(u8, id, "i_haz_configuration")) {
                try server.resolveConfiguration();
            }
            return;
        },
    };

    if (std.mem.eql(u8, id, "semantic_tokens_refresh")) {
        //
    } else if (std.mem.eql(u8, id, "inlay_hints_refresh")) {
        //
    } else if (std.mem.eql(u8, id, "progress")) {
        //
    } else if (std.mem.startsWith(u8, id, "register")) {
        //
    } else if (std.mem.eql(u8, id, "apply_edit")) {
        //
    } else if (std.mem.eql(u8, id, "i_haz_configuration")) {
        try server.handleConfiguration(result orelse .null);
    } else {
        log.warn("received response from client with id '{s}' that has no handler!", .{id});
    }
}

fn convertError(err: Error) std.Io.Cancelable!lsp.JsonRPCMessage.Response.Error.Code {
    return @fromBackingInt(switch (err) {
        error.Canceled => return error.Canceled,
        error.OutOfMemory => @backingInt(types.ErrorCodes.InternalError),
        error.ParseError => @backingInt(types.ErrorCodes.ParseError),
        error.InvalidRequest => @backingInt(types.ErrorCodes.InvalidRequest),
        error.MethodNotFound => @backingInt(types.ErrorCodes.MethodNotFound),
        error.InvalidParams => @backingInt(types.ErrorCodes.InvalidParams),
        error.InternalError => @backingInt(types.ErrorCodes.InternalError),
        error.ServerNotInitialized => @backingInt(types.ErrorCodes.ServerNotInitialized),
        error.RequestFailed => @backingInt(types.LSPErrorCodes.RequestFailed),
        error.ServerCancelled => @backingInt(types.LSPErrorCodes.ServerCancelled),
        error.ContentModified => @backingInt(types.LSPErrorCodes.ContentModified),
        error.RequestCancelled => @backingInt(types.LSPErrorCodes.RequestCancelled),
    });
}

fn messageId(msg: Message) ?lsp.JsonRPCMessage.ID {
    return switch (msg) {
        .request => |request| request.id,
        .notification, .response => null,
    };
}

fn formatMessage(message: Message, writer: *std.Io.Writer) std.Io.Writer.Error!void {
    switch (message) {
        .request => |request| try writer.print("request-{f}-{t}", .{ std.json.fmt(request.id, .{}), request.params }),
        .notification => |notification| try writer.print("notification-{t}", .{notification.params}),
        .response => |response| try writer.print("response-{f}", .{std.json.fmt(response.id, .{})}),
    }
}

fn fmtMessage(message: Message) std.fmt.Alt(Message, formatMessage) {
    return .{ .data = message };
}
