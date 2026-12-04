const std = @import("std");
const lsp = @import("lsp");

const Transport = @This();

work_group: ?*std.Io.Group,
inner_transport: *lsp.Transport,

pub fn writeMessage(
    transport: *Transport,
    io: std.Io,
    allocator: std.mem.Allocator,
    comptime Message: type,
    message: Message,
) std.mem.Allocator.Error!void {
    blk: {
        const group = transport.work_group orelse break :blk;
        group.concurrent(io, foo(Message), .{ io, allocator, transport.inner_transport, message }) catch |err| switch (err) {
            error.ConcurrencyUnavailable => break :blk,
        };
        return;
    }
    const json_message = try std.json.Stringify.valueAlloc(
        allocator,
        message,
        .{ .emit_null_optional_fields = false },
    );
    defer allocator.free(json_message);

    try transport.inner_transport.writeJsonMessage(io, json_message);
}

fn foo(comptime Message: type) fn (io: std.Io, gpa: std.mem.Allocator, transport: *lsp.Transport, message: Message) void {
    return struct {
        fn foo(io: std.Io, gpa: std.mem.Allocator, transport: *lsp.Transport, message: Message) void {
            const json_message = try std.json.Stringify.valueAlloc(
                gpa,
                message,
                .{ .emit_null_optional_fields = false },
            );
            defer gpa.free(json_message);
            try transport.writeJsonMessage(io, json_message);
        }
    }.foo;
}
