//! Identity for the out-of-band stop path. Never signal a numeric PID after
//! checking it: the kernel may recycle the number between those two calls.
const std = @import("std");
const os = @import("builtin").os.tag;
const proc = @import("../proc.zig");
const windows_process = @import("../windows_supervisor.zig");
const windows = std.os.windows;
const linux = std.os.linux;
const Instance = @This();

pid: u32,
proof: switch (os) {
    .windows => u64,
    .linux => struct { boot: [36]u8, start: u64 },
    .macos => struct { boot: [36]u8, audit: [8]u32 },
    else => void,
},

fn current(io: std.Io) !Instance {
    const pid = proc.currentPid();
    return .{ .pid = pid, .proof = switch (os) {
        .windows => (try windows_process.readIdentity(windows.GetCurrentProcess())).creation_time,
        .linux => .{ .boot = try bootId(io), .start = try startTime(io, pid) },
        .macos => blk: {
            var audit: [8]u32 = undefined;
            var count: u32 = audit.len;
            if (std.c.task_info(std.c.mach_task_self(), 15, @ptrCast(&audit), &count) != 0 or count != audit.len)
                return error.DaemonIdentityUnavailable;
            break :blk .{ .boot = try bootId(io), .audit = audit };
        },
        else => return error.DaemonIdentityUnavailable,
    } };
}

pub fn publish(io: std.Io, path: []const u8) !void {
    const instance = try current(io);
    var bytes: [512]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&bytes);
    try std.json.Stringify.value(instance, .{}, &writer);
    var file = try std.Io.Dir.cwd().createFileAtomic(io, path, .{ .replace = true });
    defer file.deinit(io);
    try file.file.writeStreamingAll(io, writer.buffered());
    try file.replace(io);
}

pub fn read(io: std.Io, arena: std.mem.Allocator, path: []const u8) !?Instance {
    const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(512)) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    const instance = std.json.parseFromSliceLeaky(Instance, arena, bytes, .{}) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return error.UnverifiedDaemonRecord,
    };
    if (instance.pid == 0 or instance.pid > std.math.maxInt(i32)) return error.UnverifiedDaemonRecord;
    if (os == .macos and instance.pid != instance.proof.audit[5]) return error.UnverifiedDaemonRecord;
    return instance;
}

const wait_ms = 3000;

/// False means this particular instance is already gone.
pub fn terminate(instance: Instance, io: std.Io) !bool {
    switch (os) {
        .windows => {
            const terminate_query_sync = 0x1 | 0x1000 | 0x100000;
            const handle = OpenProcess(terminate_query_sync, 0, instance.pid) orelse return switch (windows.GetLastError()) {
                .INVALID_PARAMETER => false,
                .ACCESS_DENIED => error.AccessDenied,
                else => error.DaemonIdentityUnavailable,
            };
            defer windows.CloseHandle(handle);
            const actual = try windows_process.readIdentity(handle);
            if (actual.creation_time != instance.proof) return false;
            if (WaitForSingleObject(handle, 0) == 0) return false;
            if (TerminateProcess(handle, 1) == 0) return error.DaemonTerminationFailed;
            if (WaitForSingleObject(handle, wait_ms) != 0) return error.DaemonExitUnconfirmed;
        },
        .linux => {
            if (!std.mem.eql(u8, &try bootId(io), &instance.proof.boot)) return false;
            const rc = linux.pidfd_open(@intCast(instance.pid), 0);
            switch (linux.errno(rc)) {
                .SUCCESS => {},
                .SRCH => return false,
                .PERM, .ACCES => return error.AccessDenied,
                else => return error.DaemonIdentityUnavailable,
            }
            const fd: i32 = @intCast(rc);
            defer _ = linux.close(fd);
            const start = startTime(io, instance.pid) catch |err| switch (err) {
                error.FileNotFound => return false,
                else => return err,
            };
            if (start != instance.proof.start) return false;
            switch (linux.errno(linux.pidfd_send_signal(fd, .KILL, null, 0))) {
                .SUCCESS => {},
                .SRCH => return false,
                .PERM => return error.AccessDenied,
                else => return error.DaemonTerminationFailed,
            }
            var poll_fd: [1]linux.pollfd = .{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
            if (linux.poll(&poll_fd, 1, wait_ms) != 1 or poll_fd[0].revents & linux.POLL.IN == 0)
                return error.DaemonExitUnconfirmed;
        },
        .macos => {
            if (!std.mem.eql(u8, &try bootId(io), &instance.proof.boot)) return false;
            const queue = std.c.kqueue();
            if (queue < 0) return error.DaemonIdentityUnavailable;
            defer _ = std.c.close(queue);
            // Register before signalling: an immediate exit must still be observable.
            const watch: [1]std.c.Kevent = .{.{ .ident = instance.pid, .filter = std.c.EVFILT.PROC, .flags = std.c.EV.ADD | std.c.EV.ONESHOT, .fflags = std.c.NOTE.EXIT, .data = 0, .udata = 0 }};
            var event: [1]std.c.Kevent = undefined;
            switch (std.c.errno(std.c.kevent(queue, &watch, 1, &event, 0, null))) {
                .SUCCESS => {},
                .SRCH => return false,
                .PERM => return error.AccessDenied,
                else => return error.DaemonIdentityUnavailable,
            }
            var token = instance.proof.audit;
            if (!try signalToken(&token, @backingInt(std.c.SIG.KILL))) return false;
            const timeout: std.c.timespec = .{ .sec = wait_ms / 1000, .nsec = 0 };
            if (std.c.kevent(queue, &watch, 0, &event, 1, &timeout) != 1 or event[0].fflags & std.c.NOTE.EXIT == 0)
                return error.DaemonExitUnconfirmed;
        },
        else => return error.DaemonIdentityUnavailable,
    }
    return true;
}

fn signalToken(token: *[8]u32, sig: c_int) !bool {
    const rc = proc_signal_with_audittoken(token, sig);
    if (rc == 0) return true;
    const code: c_int = if (rc < 0) @intCast(@backingInt(std.c.errno(rc))) else rc;
    return switch (code) {
        @backingInt(std.c.E.SRCH) => false,
        @backingInt(std.c.E.PERM) => error.AccessDenied,
        else => error.DaemonTerminationFailed,
    };
}

fn bootId(io: std.Io) ![36]u8 {
    var bytes: [37]u8 = undefined;
    if (os == .macos) {
        var len: usize = bytes.len;
        if (std.c.sysctlbyname("kern.bootsessionuuid", &bytes, &len, null, 0) != 0 or len != bytes.len)
            return error.DaemonIdentityUnavailable;
    } else {
        const text = try std.Io.Dir.cwd().readFile(io, "/proc/sys/kernel/random/boot_id", &bytes);
        if (text.len != bytes.len or text[36] != '\n') return error.DaemonIdentityUnavailable;
    }
    return bytes[0..36].*;
}

fn startTime(io: std.Io, pid: u32) !u64 {
    var path: [32]u8 = undefined;
    var bytes: [4096]u8 = undefined;
    const stat = try std.Io.Dir.cwd().readFile(io, try std.fmt.bufPrint(&path, "/proc/{d}/stat", .{pid}), &bytes);
    // The comm field may itself contain spaces and closing parentheses.
    const end = std.mem.lastIndexOfScalar(u8, stat, ')') orelse return error.DaemonIdentityUnavailable;
    var fields = std.mem.tokenizeScalar(u8, stat[end + 1 ..], ' ');
    for (3..22) |_| _ = fields.next() orelse return error.DaemonIdentityUnavailable;
    return std.fmt.parseInt(u64, fields.next() orelse return error.DaemonIdentityUnavailable, 10);
}

extern "kernel32" fn OpenProcess(u32, i32, u32) callconv(.winapi) ?windows.HANDLE;
extern "kernel32" fn TerminateProcess(windows.HANDLE, u32) callconv(.winapi) i32;
extern "kernel32" fn WaitForSingleObject(windows.HANDLE, u32) callconv(.winapi) u32;
extern "c" fn proc_signal_with_audittoken(*[8]u32, c_int) c_int;

test "daemon instance record identifies this process and refuses PID-only records" {
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var scratch = std.heap.ArenaAllocator.init(t.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const path = try std.fs.path.join(arena, &.{ ".zig-cache", "tmp", &tmp.sub_path, "daemon.pid" });
    try t.expectEqual(null, try read(t.io, arena, path));
    try tmp.dir.writeFile(t.io, .{ .sub_path = "daemon.pid", .data = "4242\n" });
    try t.expectError(error.UnverifiedDaemonRecord, read(t.io, arena, path));
    try publish(t.io, path);
    try t.expectEqualDeep(try current(t.io), (try read(t.io, arena, path)).?);
}
