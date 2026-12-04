const std = @import("std");
const builtin = @import("builtin");
const sync_pull = @import("sync_pull.zig");
const t = std.testing;

const Entry = struct {
    name: []const u8,
    contents: ?[]const u8 = null,
};

fn archive(arena: std.mem.Allocator, entries: []const Entry) ![]const u8 {
    var bytes: std.Io.Writer.Allocating = .init(arena);
    var tar: std.tar.Writer = .{ .underlying_writer = &bytes.writer };
    for (entries) |entry| {
        if (entry.contents) |contents| {
            try tar.writeFileBytes(entry.name, contents, .{});
        } else {
            try tar.writeDir(entry.name, .{});
        }
    }
    try tar.finishPedantically();
    return bytes.written();
}

fn expectFile(dir: std.Io.Dir, name: []const u8, expected: []const u8) !void {
    const contents = try dir.readFileAlloc(t.io, name, t.allocator, .limited(expected.len + 1));
    defer t.allocator.free(contents);
    try t.expectEqualSlices(u8, expected, contents);
}

fn expectAbsent(dir: std.Io.Dir, name: []const u8) !void {
    try t.expectError(error.FileNotFound, dir.statFile(t.io, name, .{ .follow_symlinks = false }));
}

test "sync pull replaces changed small files on consecutive pulls and preserves local additions" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var pool = std.heap.ArenaAllocator.init(t.allocator);
    defer pool.deinit();
    const arena = pool.allocator();
    try tmp.dir.writeFile(t.io, .{ .sub_path = "local-only", .data = "local" });

    for ([_][]const u8{ "first version", "\x00\xff" }) |version| {
        var reader: std.Io.Reader = .fixed(try archive(arena, &.{
            .{ .name = "./nested" },
            .{ .name = "./nested/item", .contents = version },
            .{ .name = "./empty", .contents = "" },
        }));
        const result = try sync_pull.apply(arena, t.io, tmp.dir, &reader);
        try t.expectEqual(@as(u64, 2), result.files);
        try t.expectEqual(@as(u64, version.len), result.bytes);
        try expectFile(tmp.dir, "nested/item", version);
        try expectFile(tmp.dir, "empty", "");
        try expectFile(tmp.dir, "local-only", "local");
        try expectAbsent(tmp.dir, ".terminus-sync-pull");
    }
}

test "sync pull preserves existing files and directories when their types conflict" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var pool = std.heap.ArenaAllocator.init(t.allocator);
    defer pool.deinit();
    const arena = pool.allocator();
    try tmp.dir.writeFile(t.io, .{ .sub_path = "version", .data = "old" });
    try tmp.dir.writeFile(t.io, .{ .sub_path = "local-file", .data = "keep" });
    try tmp.dir.createDir(t.io, "local-dir", .default_dir);
    try tmp.dir.writeFile(t.io, .{ .sub_path = "local-dir/keep", .data = "keep" });

    for ([_]Entry{ .{ .name = "local-file" }, .{ .name = "local-dir", .contents = "file" } }) |conflict| {
        var reader: std.Io.Reader = .fixed(try archive(arena, &.{
            .{ .name = "version", .contents = "new" }, conflict,
        }));
        try t.expectError(error.DestinationTypeConflict, sync_pull.apply(arena, t.io, tmp.dir, &reader));
        try expectFile(tmp.dir, "version", "old");
        try expectFile(tmp.dir, "local-file", "keep");
        try expectFile(tmp.dir, "local-dir/keep", "keep");
        try expectAbsent(tmp.dir, ".terminus-sync-pull");
    }
}

test "sync pull publishes no entries from a truncated archive" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var pool = std.heap.ArenaAllocator.init(t.allocator);
    defer pool.deinit();
    const arena = pool.allocator();
    try tmp.dir.writeFile(t.io, .{ .sub_path = "version", .data = "old" });
    const bytes = try archive(arena, &.{
        .{ .name = "version", .contents = "new" },
        .{ .name = "later", .contents = "truncated" },
    });
    // A valid first entry and a valid second header precede the missing payload.
    var reader: std.Io.Reader = .fixed(bytes[0 .. 3 * 512 + 2]);
    try t.expectError(error.EndOfStream, sync_pull.apply(arena, t.io, tmp.dir, &reader));
    try expectFile(tmp.dir, "version", "old");
    try expectAbsent(tmp.dir, "later");
    try expectAbsent(tmp.dir, ".terminus-sync-pull");
    // Ending exactly after a complete entry also leaves the archive incomplete.
    reader = .fixed(bytes[0 .. 2 * 512]);
    try t.expectError(error.EndOfStream, sync_pull.apply(arena, t.io, tmp.dir, &reader));
    try expectFile(tmp.dir, "version", "old");
    try expectAbsent(tmp.dir, ".terminus-sync-pull");
}

test "sync pull refuses a local directory symlink used by an archive entry" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var pool = std.heap.ArenaAllocator.init(t.allocator);
    defer pool.deinit();
    const arena = pool.allocator();
    try tmp.dir.createDir(t.io, "original", .default_dir);
    try tmp.dir.writeFile(t.io, .{ .sub_path = "original/item", .data = "local" });
    tmp.dir.symLink(t.io, "original", "alias", .{ .is_directory = true }) catch |err| {
        if (builtin.os.tag == .windows and (err == error.AccessDenied or err == error.PermissionDenied)) return error.SkipZigTest;
        return err;
    };
    var reader: std.Io.Reader = .fixed(try archive(arena, &.{.{ .name = "alias/item", .contents = "new" }}));
    try t.expectError(error.DestinationTypeConflict, sync_pull.apply(arena, t.io, tmp.dir, &reader));
    try expectFile(tmp.dir, "original/item", "local");
    try t.expectEqual(.sym_link, (try tmp.dir.statFile(t.io, "alias", .{ .follow_symlinks = false })).kind);
    try expectAbsent(tmp.dir, ".terminus-sync-pull");
}
