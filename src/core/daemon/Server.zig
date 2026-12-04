//! Local Unix-socket daemon. SSH connections belong to individual CLI sockets.
//! A file lock serializes listener startup, stale-socket recovery and cleanup.
//! Each client runs on its own thread; the watchdog bounds idle and stuck work.
const std = @import("std");
const protocol = @import("protocol.zig");
const Instance = @import("Instance.zig");
const Ssh = @import("../ssh/Client.zig");
const currentPid = @import("../proc.zig").currentPid;

const default_idle_exit_ns: i96 = 5 * std.time.ns_per_min;
/// Backstop for a truly wedged request (transport hang the key-format
/// guards didn't catch): after this long with no request starting or
/// finishing, the daemon exits rather than linger forever. Long
/// legitimate work keeps the daemon alive as long as *something*
/// completes now and then; a lone request older than this is presumed
/// dead. Override with TERMINUS_DAEMON_REQUEST_MAX_SECS.
const default_request_max_ns: i96 = 60 * std.time.ns_per_min;

fn envNs(environ: *std.process.Environ.Map, name: []const u8, default: i96) i96 {
    const text = environ.get(name) orelse return default;
    const secs = std.fmt.parseInt(u32, text, 10) catch return default;
    return @as(i96, secs) * std.time.ns_per_s;
}

var last_activity_ns: std.atomic.Value(i64) = .init(0);
var active_requests: std.atomic.Value(i64) = .init(0);
var endpoints_removed: std.atomic.Value(bool) = .init(false);

pub fn socketPath(arena: std.mem.Allocator, environ: *std.process.Environ.Map) ![]u8 {
    const home = environ.get("USERPROFILE") orelse environ.get("HOME") orelse
        return error.NoHomeDirectory;
    return std.fs.path.join(arena, &.{ home, ".terminus", "daemon.sock" });
}

/// The identity record lets force recovery bypass a wedged socket.
pub fn pidFilePath(arena: std.mem.Allocator, environ: *std.process.Environ.Map) ![]u8 {
    const home = environ.get("USERPROFILE") orelse environ.get("HOME") orelse
        return error.NoHomeDirectory;
    return std.fs.path.join(arena, &.{ home, ".terminus", "daemon.pid" });
}

fn nowNs(io: std.Io) i64 {
    return @intCast(@divTrunc(std.Io.Timestamp.now(io, .awake).nanoseconds, 1));
}

pub fn run(io: std.Io, gpa: std.mem.Allocator, arena: std.mem.Allocator, environ: *std.process.Environ.Map) !void {
    // libssh2's global initialization is not a per-connection operation. Doing
    // it before worker threads exist prevents the daemon's first SSH request
    // from racing process initialization while later requests proceed.
    try Ssh.initialize();
    const path = try socketPath(arena, environ);
    const pid_path = try pidFilePath(arena, environ);
    const dir = std.fs.path.dirname(path).?;
    try std.Io.Dir.cwd().createDirPath(io, dir);
    // Keep stale-socket recovery and shutdown cleanup exclusive across daemon starts.
    const lock_path = try std.fs.path.join(arena, &.{ dir, "daemon.lock" });
    const lock = std.Io.Dir.cwd().createFile(io, lock_path, .{
        .truncate = false,
        .lock = .exclusive,
        .lock_nonblocking = true,
    }) catch |err| switch (err) {
        error.WouldBlock => return,
        else => return err,
    };
    defer lock.close(io);
    const idle_ns = envNs(environ, "TERMINUS_DAEMON_IDLE_SECS", default_idle_exit_ns);
    const request_max_ns = envNs(environ, "TERMINUS_DAEMON_REQUEST_MAX_SECS", default_request_max_ns);

    const address = try std.Io.net.UnixAddress.init(path);
    var server = address.listen(io, .{}) catch |err| switch (err) {
        error.AddressInUse, error.AddressUnavailable => {
            // Either a live daemon (fine, nothing to do) or a stale file.
            if (isLive(io, path)) return;
            std.Io.Dir.cwd().deleteFile(io, path) catch {};
            var retry_address = try std.Io.net.UnixAddress.init(path);
            var retry = try retry_address.listen(io, .{});
            return serve(io, gpa, &retry, path, pid_path, idle_ns, request_max_ns);
        },
        else => return err,
    };
    return serve(io, gpa, &server, path, pid_path, idle_ns, request_max_ns);
}

fn isLive(io: std.Io, path: []const u8) bool {
    const address = std.Io.net.UnixAddress.init(path) catch return false;
    var stream = address.connect(io) catch return false;
    stream.close(io);
    return true;
}

fn serve(io: std.Io, gpa: std.mem.Allocator, server: *std.Io.net.Server, path: []const u8, pid_path: []const u8, idle_ns: i96, request_max_ns: i96) !void {
    defer server.deinit(io);
    endpoints_removed.store(false, .monotonic);
    last_activity_ns.store(nowNs(io), .monotonic);
    errdefer std.Io.Dir.cwd().deleteFile(io, path) catch {};
    try Instance.publish(io, pid_path);
    errdefer std.Io.Dir.cwd().deleteFile(io, pid_path) catch {};

    // Watchdog: exits the whole process on idle (or wedge, see above).
    // process.exit skips defers, so it removes the socket + pid files itself.
    const watchdog = try std.Thread.spawn(.{}, watchdogMain, .{ io, path, pid_path, idle_ns, request_max_ns });
    watchdog.detach();

    while (true) {
        const stream = server.accept(io) catch break;
        const thread = std.Thread.spawn(.{}, connectionMain, .{ io, gpa, stream, path, pid_path }) catch {
            var s = stream;
            s.close(io);
            continue;
        };
        thread.detach();
    }

    removeEndpoints(io, path, pid_path);
}

fn removeEndpoints(io: std.Io, path: []const u8, pid_path: []const u8) void {
    // A stop request and the watchdog can finish together.
    if (endpoints_removed.swap(true, .acq_rel)) return;
    std.Io.Dir.cwd().deleteFile(io, pid_path) catch {};
    std.Io.Dir.cwd().deleteFile(io, path) catch {};
}

fn watchdogMain(io: std.Io, path: []const u8, pid_path: []const u8, idle_ns: i96, request_max_ns: i96) void {
    while (true) {
        std.Io.sleep(io, .{ .nanoseconds = 5 * std.time.ns_per_s }, .awake) catch {};
        const idle: i96 = nowNs(io) - last_activity_ns.load(.monotonic);
        const active = active_requests.load(.monotonic);
        if (active == 0 and idle > idle_ns) {
            removeEndpoints(io, path, pid_path);
            std.process.exit(0);
        }
        // In-flight requests hold the daemon open — unless nothing has
        // started or finished for so long that the transport is presumed
        // wedged (later CLIs fall back to direct SSH).
        if (active > 0 and idle > request_max_ns) {
            removeEndpoints(io, path, pid_path);
            std.process.exit(1);
        }
    }
}

fn connectionMain(io: std.Io, gpa: std.mem.Allocator, stream_value: std.Io.net.Stream, path: []const u8, pid_path: []const u8) void {
    var stream = stream_value;
    defer stream.close(io);
    const stop = handleConnection(io, gpa, &stream) catch false;
    if (stop) {
        removeEndpoints(io, path, pid_path);
        std.process.exit(0);
    }
}

/// Serves requests on one connection until the client disconnects (a CLI
/// invocation sends several — e.g. tmux poll loops). Returns true when the
/// daemon should shut down (stop request).
fn handleConnection(
    io: std.Io,
    gpa: std.mem.Allocator,
    stream: *std.Io.net.Stream,
) !bool {
    // Eight bytes is all this has to hold — the payload is read into the
    // per-request arena at exactly its announced size. It was a 1 MiB array on
    // every connection thread's stack.
    var read_buffer: [1 << 12]u8 = undefined;
    var reader = stream.reader(io, &read_buffer);
    var write_buffer: [1 << 16]u8 = undefined;
    var writer = stream.writer(io, &write_buffer);

    return serveRequests(io, gpa, &reader.interface, &writer.interface, SshDialer{});
}

const SshDialer = struct {
    const Connection = Ssh;
    fn open(_: @This(), request: protocol.Request) RunError!Ssh {
        return connectFor(request);
    }
};

fn serveRequests(
    io: std.Io,
    gpa: std.mem.Allocator,
    reader: *std.Io.Reader,
    writer: *std.Io.Writer,
    dialer: anytype,
) !bool {
    var live: ?struct { key: [32]u8, client: @TypeOf(dialer).Connection } = null;
    defer if (live) |*last| last.client.deinit();
    requests: while (true) {
        // Per-request arena: request/response buffers die with the request. It
        // owns the frame payload too, so it must outlive the parse below.
        var request_arena = std.heap.ArenaAllocator.init(gpa);
        defer request_arena.deinit();
        const arena = request_arena.allocator();

        const payload = protocol.readFrame(reader, arena) catch |err| {
            // A framing error cannot be resynchronised — the stream position is
            // no longer known, so reading on would turn one bad frame into a
            // run of them. Say so once and end the connection. This is also the
            // path a *older* client lands on: its unframed line fails the
            // header, it gets one framed refusal terminated by the newline it
            // is delimiting on, and it falls back to direct SSH rather than
            // waiting for a reply that would never come.
            respondError(writer, @errorName(err), false) catch {};
            return false;
        } orelse return false;
        if (payload.len == 0) continue;
        last_activity_ns.store(nowNs(io), .monotonic);
        _ = active_requests.fetchAdd(1, .monotonic);
        defer {
            _ = active_requests.fetchSub(1, .monotonic);
            last_activity_ns.store(nowNs(io), .monotonic);
        }

        const request = protocol.parseMessage(protocol.Request, arena, payload) catch |err| {
            try respondError(writer, @errorName(err), false);
            continue;
        };

        switch (request.op) {
            .ping => {
                try protocol.writeMessage(writer, protocol.Response{
                    .v = protocol.version,
                    .ok = true,
                    .pid = currentPid(),
                });
                continue;
            },
            .stop => {
                try protocol.writeMessage(writer, protocol.Response{
                    .v = protocol.version,
                    .ok = true,
                });
                return true;
            },
            .authorise, .exec => {},
        }

        const key = request.connectionKey();
        if (live) |*previous| {
            if (!std.crypto.timing_safe.eql([32]u8, previous.key, key)) {
                previous.client.deinit();
                live = null;
            }
        }
        var retained: Ssh.Retained = .{};
        const result = while (true) {
            const reused = live != null;
            if (!reused) {
                const client = dialer.open(request) catch |err| {
                    try respondError(writer, refusalText(err), false);
                    continue :requests;
                };
                live = .{ .key = key, .client = client };
            }
            if (request.op == .authorise) {
                try protocol.writeMessage(writer, protocol.Response{ .v = protocol.version, .ok = true, .pid = currentPid() });
                continue :requests;
            }
            break runOn(&live.?.client, arena, request, &retained) catch |err| {
                live.?.client.deinit();
                live = null;
                // No exec request can have reached the host before channel open.
                const could_have_run = err != error.ChannelOpenFailed;
                if (reused and !could_have_run) continue;
                try respondError(writer, refusalText(err), could_have_run);
                continue :requests;
            };
        };
        const response = protocol.execResponse(
            result,
            if (request.output == .retained) retained else null,
        );

        protocol.writeMessage(writer, response) catch |err| switch (err) {
            // Only a `.whole` request can get here: `.retained` output is
            // bounded by `Ssh.output_ceiling` and a comptime assertion in
            // `protocol` holds its widest encoding under the frame. Refused by
            // name and never shortened — a `.whole` caller asked for every byte
            // precisely because it is going to verify a digest over them.
            error.FrameTooLarge => try respondTooLarge(writer, response),
            else => return err,
        };
    }
}

/// What running one exec can fail with. Named rather than inferred so the
/// signature says which layer each failure came from.
pub const RunError = Ssh.ExecError || Ssh.InputError || Ssh.ConnectError ||
    Ssh.AuthError || error{AuthMissing};

/// `@errorName`, except for the refusals whose name alone would send an operator
/// looking for a network fault that is not there.
///
/// Any local process can write to this socket, so the refusal has to be legible
/// on its own — it is not only the CLI that reads it.
///
/// Measured against the live host on 2026-08-24: a mismatch over this transport
/// came back with **no message at all** and settled `indeterminate`, while the
/// direct transport gave a paragraph naming both fingerprints and exited 1. Two
/// separate defects, and this fixes the legible one. The disposition is recorded
/// in `docs/v2.0-progress.md` — a refusal the daemon issues before it dials is
/// proof the command did not run, and `indeterminate` says the opposite.
pub fn refusalText(err: RunError) []const u8 {
    return switch (err) {
        error.NoTrustRoot =>
        \\no host-key authority travelled with this request, so the daemon will not open an SSH session.
        \\The daemon holds no database on purpose — its protocol carries both the auth material and the
        \\caller's pins in every request — so a request that arrives without pins is one whose sender had
        \\none to send. Record a pin for this server ('terminus server pin <name>') and retry.
        ,
        error.HostKeyMismatch =>
        \\the host key this server presented is not the one the request pinned, and nothing was sent.
        \\Either the host was rebuilt, or something is answering for it. The daemon will not decide which,
        \\and it will not connect. Check the fingerprint out of band with 'ssh-keyscan', and only if it
        \\matches what the host really has, record the change with 'terminus server pin <name> --rotate'.
        ,
        error.HostKeyNotPinned =>
        \\the request carried pins, but none of them is for the key type this server presented, so nothing
        \\vouches for it and no session was opened. Pin the type the host actually offers — the direct
        \\transport ('--no-daemon') names it in its refusal.
        ,
        error.HostKeyUnreadable =>
        \\this server presented a host key of a type this build cannot name, so it cannot be compared
        \\against a pin and no session was opened. This is a refusal rather than a fallback: a key that
        \\cannot be identified cannot be the pinned one.
        ,
        else => @errorName(err),
    };
}

/// The one place the daemon chooses an output discipline.
///
/// `.retained` goes through `Ssh.execRetained`, which applies
/// `Ssh.output_ceiling` **as the channel is drained** — so the daemon's own peak
/// is the ceiling and not the command's output. It used to call `Ssh.exec` for
/// everything, which keeps every byte by contract, and so a command printing ten
/// gigabytes cost the daemon ten gigabytes.
fn runOn(
    client: anytype,
    arena: std.mem.Allocator,
    request: protocol.Request,
    retained: *Ssh.Retained,
) RunError!Ssh.ExecResult {
    return switch (request.output) {
        .whole => client.exec(arena, request.command),
        // No input: the protocol carries a command and an answer and no third
        // channel, and `Executor.execRetained` refuses on this transport before
        // anything is sent rather than handing a stdin-reading command an
        // immediate EOF.
        .retained => client.execRetained(arena, request.command, null, retained),
    };
}

fn connectFor(request: protocol.Request) !Ssh {
    // The authority comes with the request. The daemon has no trust store —
    // its protocol carries auth material in every request precisely so it never
    // touches sqlite — so it cannot read a `host_pins` row. Opening the default
    // database instead would be worse than refusing: a CLI running against
    // `--db <other>` would have its connections authorised by a trust root the
    // operator never recorded a pin in, and a background daemon would open the
    // user's real store.
    //
    // So the process that holds the store does the reading, and this process
    // does the comparing. `Lookup` searches the list by key type and is never
    // handed the presented fingerprint, which is the same ignorance
    // `Ssh.TrustRoot.Pins.recorded` requires locally: a wrong lookup can refuse
    // a host that should have been allowed, and cannot accept one that should
    // not.
    var lookup: Lookup = .{ .request = request };
    var observed: ?Ssh.HostKey = null;
    var client = try Ssh.connect(request.host, request.port, lookup.trustRoot(), &observed);
    errdefer client.deinit();
    const auth: Ssh.Auth = switch (request.auth) {
        .none => return error.AuthMissing,
        .password => |password| .{ .password = password },
        .key => |key_auth| .{ .key = .{
            .private = key_auth.private,
            .public = key_auth.public,
            .passphrase = key_auth.passphrase,
        } },
    };
    try client.authenticate(request.username, auth);
    return client;
}

/// The request's own pins, as a `TrustRoot`.
const Lookup = struct {
    request: protocol.Request,

    fn recorded(context: *anyopaque, key_type: []const u8) ?[]const u8 {
        const self: *Lookup = @ptrCast(@alignCast(context));
        const pins = switch (self.request.trust) {
            // Unreachable through `trustRoot`, which answers `.none` for this
            // case so `connect` refuses before dialling. Present so that this
            // function has no arm that could invent an authority.
            .none => return null,
            .pins => |list| list,
        };
        for (pins) |pin| {
            if (std.mem.eql(u8, pin.key_type, key_type)) return pin.fingerprint;
        }
        return null;
    }

    fn trustRoot(self: *Lookup) Ssh.TrustRoot {
        return switch (self.request.trust) {
            .none => .none,
            // `trust_on_first_use` is left at its default `false` and there is
            // no wire field that could set it: recording what answered needs a
            // store, and this process has none. A first-use flow belongs on the
            // direct transport, where the writer is.
            .pins => .{ .pins = .{ .context = self, .recorded = recorded } },
        };
    }
};

/// `dialled` is the caller's answer to "could this have run?", and it is a
/// parameter rather than a default because the two answers settle differently on
/// the other side: `false` licenses a proven failure and leaves the scope free,
/// `true` forces `indeterminate`. Getting it wrong in the `false` direction is a
/// claim that nothing ran when something may have.
fn respondError(writer: *std.Io.Writer, message: []const u8, dialled: bool) !void {
    try protocol.writeMessage(writer, protocol.Response{
        .v = protocol.version,
        .ok = false,
        .dialled = dialled,
        // Bounded here, because this is the one field of a reply whose width is
        // not a function of the output ceiling.
        .@"error" = message[0..@min(message.len, protocol.max_error_bytes)],
    });
}

/// The refusal for a reply that will not fit a frame.
///
/// Names both numbers, because "too large" without them tells an operator
/// nothing about whether the request was unreasonable or the limit is. The
/// remedy is the direct transport, which frames nothing.
fn respondTooLarge(writer: *std.Io.Writer, response: protocol.Response) !void {
    var buffer: [protocol.max_error_bytes]u8 = undefined;
    const size = protocol.payloadLen(response) catch 0;
    const message = std.fmt.bufPrint(
        &buffer,
        "reply of {d} bytes exceeds the {d}-byte daemon protocol frame; put --no-daemon after the command target, for example: terminus exec <server> --no-daemon ...",
        .{ size, protocol.max_frame_bytes },
    ) catch "reply exceeds the daemon protocol frame; rerun as terminus exec <server> --no-daemon ...";
    // `true`, and this is the one that matters: this reply is sent after the
    // command ran. A frame that will not fit is not a command that did not run,
    // and saying otherwise would release a scope over work that happened.
    try respondError(writer, message, true);
}

// --- The daemon's borrowed authority -----------------------------------------
//
// These are in this file rather than in `transport_test.zig` because the things
// under test is private to it: a trust-root lookup. Making it
// `pub` so a sibling could reach them would widen the surface for the benefit of
// the gate, which is the trade this tree does not take.

const testing = std.testing;

fn requestWith(trust: protocol.Request.Trust) protocol.Request {
    return .{
        .v = protocol.version,
        .op = .exec,
        .host = "10.0.0.1",
        .port = 22,
        .username = "ubuntu",
        .auth = .{ .password = "hunter2" },
        .trust = trust,
    };
}

test "one CLI socket reuses one authenticated SSH connection until authority changes or exec fails" {
    const Counts = struct { opens: i32 = 0, closes: usize = 0, commands: usize = 0 };
    const Dialer = struct {
        counts: *Counts,
        const Connection = struct {
            counts: *Counts,
            id: i32,

            fn deinit(self: *@This()) void {
                self.counts.closes += 1;
            }

            fn exec(self: *@This(), _: std.mem.Allocator, command: []const u8) Ssh.ExecError!Ssh.ExecResult {
                self.counts.commands += 1;
                if (std.mem.eql(u8, command, "lost")) return error.ReadFailed;
                if (std.mem.eql(u8, command, "stale") and self.id == 5) return error.ChannelOpenFailed;
                if (std.mem.eql(u8, command, "refused")) return error.ChannelOpenFailed;
                if (std.mem.eql(u8, command, "startup")) return error.ExecFailed;
                return .{ .exit_code = self.id, .stdout = &.{}, .stderr = &.{} };
            }

            fn execRetained(self: *@This(), arena: std.mem.Allocator, command: []const u8, _: ?Ssh.InputStream, _: *Ssh.Retained) Ssh.ExecError!Ssh.ExecResult {
                return self.exec(arena, command);
            }
        };

        fn open(self: @This(), request: protocol.Request) RunError!Connection {
            self.counts.opens += 1;
            if (request.auth == .none) return error.AuthMissing;
            return .{ .counts = self.counts, .id = self.counts.opens };
        }
    };
    const t = std.testing;
    var frames: std.Io.Writer.Allocating = .init(t.allocator);
    defer frames.deinit();
    var request = requestWith(.{ .pins = &.{.{ .key_type = "rsa", .fingerprint = "first" }} });
    request.op = .authorise;
    try protocol.writeMessage(&frames.writer, request);
    request.op = .exec;
    request.command = "one";
    try protocol.writeMessage(&frames.writer, request);
    request.output = .retained;
    request.command = "two";
    try protocol.writeMessage(&frames.writer, request);
    request.trust = .{ .pins = &.{.{ .key_type = "rsa", .fingerprint = "replacement" }} };
    try protocol.writeMessage(&frames.writer, request);
    const auth = request.auth;
    request.auth = .none;
    try protocol.writeMessage(&frames.writer, request);
    request.auth = auth;
    request.command = "lost";
    try protocol.writeMessage(&frames.writer, request);
    request.command = "next";
    try protocol.writeMessage(&frames.writer, request);
    for ([_][]const u8{ "stale", "refused", "refused", "warm", "startup", "next", "lost", "last" }) |command| {
        request.command = command;
        try protocol.writeMessage(&frames.writer, request);
    }

    var counts: Counts = .{};
    var frames_in: std.Io.Reader = .fixed(frames.written());
    var replies: std.Io.Writer.Allocating = .init(t.allocator);
    defer replies.deinit();
    try t.expect(!try serveRequests(t.io, t.allocator, &frames_in, &replies.writer, Dialer{ .counts = &counts }));
    try t.expectEqual(11, counts.opens);
    try t.expectEqual(10, counts.closes);
    try t.expectEqual(15, counts.commands);

    var reply_arena = std.heap.ArenaAllocator.init(t.allocator);
    defer reply_arena.deinit();
    const arena = reply_arena.allocator();
    var replies_in: std.Io.Reader = .fixed(replies.written());
    const Reply = union(enum) { exit: i32, unsent: []const u8, unknown: []const u8 };
    const expected = [_]Reply{
        .{ .exit = 0 },                     .{ .exit = 1 },                     .{ .exit = 1 },  .{ .exit = 2 },
        .{ .unsent = "AuthMissing" },       .{ .unknown = "ReadFailed" },       .{ .exit = 5 },  .{ .exit = 6 },
        .{ .unsent = "ChannelOpenFailed" }, .{ .unsent = "ChannelOpenFailed" }, .{ .exit = 9 },  .{ .unknown = "ExecFailed" },
        .{ .exit = 10 },                    .{ .unknown = "ReadFailed" },       .{ .exit = 11 },
    };
    for (expected) |want| {
        const payload = (try protocol.readFrame(&replies_in, arena)).?;
        const reply = try protocol.parseMessage(protocol.Response, arena, payload);
        try t.expectEqual(want == .exit, reply.ok);
        switch (want) {
            .exit => |id| try t.expectEqual(id, reply.exitCode),
            .unsent, .unknown => |message| {
                try t.expectEqualStrings(message, reply.@"error".?);
                try t.expectEqual(want == .unknown, reply.dialled);
            },
        }
    }
    try t.expectEqual(null, try protocol.readFrame(&replies_in, arena));
}

test "gate: the daemon's lookup answers by key type and never invents an authority" {
    const ed = protocol.Request.Trust.Pin{
        .key_type = "ssh-ed25519",
        .fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    };
    const rsa = protocol.Request.Trust.Pin{
        .key_type = "ssh-rsa",
        .fingerprint = "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
    };

    var lookup: Lookup = .{ .request = requestWith(.{ .pins = &.{ ed, rsa } }) };
    try testing.expectEqualStrings(ed.fingerprint, Lookup.recorded(&lookup, "ssh-ed25519").?);
    try testing.expectEqualStrings(rsa.fingerprint, Lookup.recorded(&lookup, "ssh-rsa").?);
    // A key type nobody pinned is not answered with somebody else's pin — that
    // would let a host offering an unpinned type be judged against a different
    // key's fingerprint.
    try testing.expect(Lookup.recorded(&lookup, "ecdsa-sha2-nistp256") == null);

    // Nothing travelled, so nothing is authorised, and `trustRoot` refuses
    // before `connect` dials rather than handing back a lookup that answers null
    // for everything — those two produce different sentences.
    var empty: Lookup = .{ .request = requestWith(.none) };
    try testing.expect(Lookup.recorded(&empty, "ssh-ed25519") == null);
    try testing.expectEqual(
        @as(std.meta.Tag(Ssh.TrustRoot), .none),
        @as(std.meta.Tag(Ssh.TrustRoot), empty.trustRoot()),
    );

    // A store that authorises nothing still gives the daemon a trust root, so
    // the refusal is `not_pinned` — the same one a direct connection produces —
    // rather than "no trust root".
    var nothing: Lookup = .{ .request = requestWith(.{ .pins = &.{} }) };
    const root = nothing.trustRoot();
    try testing.expectEqual(@as(std.meta.Tag(Ssh.TrustRoot), .pins), @as(std.meta.Tag(Ssh.TrustRoot), root));
    try testing.expect(Lookup.recorded(&nothing, "ssh-ed25519") == null);
}

test "gate: no wire field can turn on trust-on-first-use over the daemon" {
    // First-use trust means *recording* the key that answered, and a process
    // with no store cannot record anything. So the daemon must not be able to
    // be told to do it — and the way that is guaranteed is that there is no
    // field to say it with.
    //
    // Held against `@typeInfo` rather than by reading the struct, because a
    // field added later is exactly the change this is here to catch.
    const pin_fields = @typeInfo(protocol.Request.Trust.Pin).@"struct";
    try testing.expectEqual(@as(usize, 2), pin_fields.field_names.len);
    try testing.expectEqualStrings("key_type", pin_fields.field_names[0]);
    try testing.expectEqualStrings("fingerprint", pin_fields.field_names[1]);

    const trust_members = @typeInfo(protocol.Request.Trust).@"union";
    try testing.expectEqual(@as(usize, 2), trust_members.field_names.len);
    try testing.expectEqualStrings("none", trust_members.field_names[0]);
    try testing.expectEqualStrings("pins", trust_members.field_names[1]);

    // There was an assertion here that the root this file builds leaves the flag
    // false. It is gone, and deliberately: `host_key_test.zig`'s
    // `gate: trust-on-first-use is turned on in exactly one place` already
    // requires the *name* to appear zero times in this file's code, which is the
    // stronger statement. Asserting it is false would have meant mentioning it,
    // and mentioning it would have broken the gate that says nobody here may.
}
