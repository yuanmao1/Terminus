//! Publish a verified tar into a local directory while preserving local-only entries.
const std = @import("std");
const builtin = @import("builtin");
const Dir = std.Io.Dir;
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const staging = ".terminus-sync-pull";
pub const Counts = struct { files: u64 = 0, bytes: u64 = 0 };

pub fn apply(arena: Allocator, io: Io, dest: Dir, reader: *Io.Reader) !Counts {
    // Exclusive creation serializes publishers for this destination and leaves
    // any backup from an interrupted run available for manual recovery.
    dest.createDir(io, staging, if (builtin.os.tag == .windows) .default_dir else .fromMode(0o700)) catch |err| switch (err) {
        error.PathAlreadyExists => return error.StagingDirectoryExists,
        else => return err,
    };
    const result = applyStaged(arena, io, dest, reader) catch |err| {
        if (err == error.RollbackFailed) return err;
        dest.deleteTree(io, staging) catch return error.StagingCleanupFailed;
        return err;
    };
    dest.deleteTree(io, staging) catch return error.StagingCleanupFailed;
    return result;
}

fn applyStaged(arena: Allocator, io: Io, dest: Dir, reader: *Io.Reader) !Counts {
    const stage = try dest.openDir(io, staging, .{ .follow_symlinks = false });
    defer stage.close(io);
    try stage.createDir(io, "new", .default_dir);
    const incoming = try stage.openDir(io, "new", .{ .iterate = true });
    defer incoming.close(io);
    const counts = try unpack(arena, io, incoming, reader);

    try stage.createDir(io, "old", .default_dir);
    const backup = try stage.openDir(io, "old", .{});
    defer backup.close(io);
    const stage_inode = (try stage.stat(io)).inode;
    var changes: std.ArrayList(Change) = .empty;
    var walker = try incoming.walk(arena);
    defer walker.deinit();
    while (try walker.next(io)) |entry| {
        const current = dest.statFile(io, entry.path, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => null,
            else => return err,
        };
        if (current) |stat| {
            if (entry.kind == .directory and stat.kind == .directory) {
                if (entry.depth() == 1 and stat.inode == stage_inode) return error.ReservedStagingPath;
                continue;
            }
            if (entry.kind == .directory or (stat.kind != .file and stat.kind != .sym_link))
                return error.DestinationTypeConflict;
        }
        try changes.append(arena, .{
            .path = try arena.dupe(u8, entry.path),
            .directory = entry.kind == .directory,
            .replace = current != null,
        });
    }

    try publishAll(io, dest, incoming, backup, changes.items);
    return counts;
}

fn publishAll(io: Io, dest: Dir, incoming: Dir, backup: Dir, changes: []Change) !void {
    for (changes, 0..) |*change, i| {
        change.publish(io, dest, incoming, backup) catch |err| {
            var reverse = std.mem.reverseIterator(changes[0 .. i + 1]);
            var failed = false;
            while (reverse.next()) |item| item.undo(io, dest, backup) catch {
                failed = true;
            };
            if (failed) return error.RollbackFailed;
            return err;
        };
    }
}

const Change = struct {
    path: []const u8,
    directory: bool,
    replace: bool,
    saved: bool = false,
    published: bool = false,

    fn publish(c: *Change, io: Io, dest: Dir, incoming: Dir, backup: Dir) !void {
        if (c.directory) {
            try dest.createDir(io, c.path, .default_dir);
        } else {
            if (c.replace) {
                if (std.fs.path.dirname(c.path)) |parent| try backup.createDirPath(io, parent);
                try dest.renamePreserve(c.path, backup, c.path, io);
                c.saved = true;
            }
            try incoming.renamePreserve(c.path, dest, c.path, io);
        }
        c.published = true;
    }

    fn undo(c: Change, io: Io, dest: Dir, backup: Dir) !void {
        if (c.published) {
            if (c.directory) try dest.deleteDir(io, c.path) else try dest.deleteFile(io, c.path);
        }
        if (c.saved) try backup.renamePreserve(c.path, dest, c.path, io);
    }
};

fn unpack(arena: Allocator, io: Io, incoming: Dir, reader: *Io.Reader) !Counts {
    var names: [Dir.max_path_bytes]u8 = undefined;
    var targets: [Dir.max_path_bytes]u8 = undefined;
    var it = std.tar.Iterator.init(reader, .{ .file_name_buffer = &names, .link_name_buffer = &targets });
    const Link = struct { path: []const u8, target: []const u8 };
    var links: std.ArrayList(Link) = .empty;
    var counts: Counts = .{};
    var buffer: [64 * 1024]u8 = undefined;
    while (try it.next()) |entry| {
        const path = entry.name;
        if (path.len == 0 or path[0] == '/' or std.mem.indexOfScalar(u8, path, 0) != null)
            return error.InvalidArchivePath;
        var parts = std.mem.tokenizeScalar(u8, path, '/');
        var at_root = true;
        while (parts.next()) |part| {
            if (std.mem.eql(u8, part, ".")) continue;
            if (std.mem.eql(u8, part, "..")) return error.InvalidArchivePath;
            if (builtin.os.tag == .windows and
                (std.mem.indexOfAny(u8, part, "\\:") != null or part[part.len - 1] == '.' or part[part.len - 1] == ' '))
                return error.InvalidArchivePath;
            if (at_root and std.ascii.eqlIgnoreCase(part, staging)) return error.ReservedStagingPath;
            at_root = false;
        }
        if (entry.kind == .directory) {
            if (!at_root) try incoming.createDirPath(io, path);
            continue;
        }
        if (at_root) return error.InvalidArchivePath;
        if (std.fs.path.dirname(path)) |parent| try incoming.createDirPath(io, parent);
        switch (entry.kind) {
            .file => {
                const file = try incoming.createFile(io, path, .{
                    .exclusive = true,
                    .permissions = if (entry.mode & 0o100 != 0) .executable_file else .default_file,
                });
                defer file.close(io);
                var writer = file.writer(io, &buffer);
                try it.streamRemaining(entry, &writer.interface);
                try writer.interface.flush();
                counts.files += 1;
                counts.bytes += entry.size;
            },
            // Creating links last prevents any archive member being written
            // through a symlink installed by a preceding member.
            .sym_link => try links.append(arena, .{
                .path = try arena.dupe(u8, path),
                .target = try arena.dupe(u8, entry.link_name),
            }),
            .directory => unreachable,
        }
    }
    // The tar command writes two zero blocks. Iterator also stops at bare EOF,
    // so require the second block before publishing a possibly truncated prefix.
    if (!std.mem.allEqual(u8, try reader.takeArray(512), 0)) return error.InvalidArchiveTrailer;
    for (links.items) |link| try incoming.symLink(io, link.target, link.path, .{});
    return counts;
}

test {
    _ = @import("sync_pull_test.zig");
}

test "publish failure restores both the current backup and prior replacements" {
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const dest = tmp.dir;
    const incoming = try dest.createDirPathOpen(t.io, "incoming", .{});
    defer incoming.close(t.io);
    const backup = try dest.createDirPathOpen(t.io, "backup", .{});
    defer backup.close(t.io);
    for ([_][]const u8{ "a", "b" }) |name| try dest.writeFile(t.io, .{ .sub_path = name, .data = "old" });
    try incoming.writeFile(t.io, .{ .sub_path = "a", .data = "new" });
    var changes = [_]Change{
        .{ .path = "a", .directory = false, .replace = true },
        .{ .path = "b", .directory = false, .replace = true },
    };
    try t.expectError(error.FileNotFound, publishAll(t.io, dest, incoming, backup, &changes));
    for (changes) |change| {
        const bytes = try dest.readFileAlloc(t.io, change.path, t.allocator, .limited(4));
        defer t.allocator.free(bytes);
        try t.expectEqualStrings("old", bytes);
    }
}
