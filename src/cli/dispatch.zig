//! Top-level subcommand routing, and the one place this build learns its own
//! version.
const std = @import("std");
const Cli = @import("cli.zig");
const Setup = @import("cmd_setup.zig");

/// `npm/package.json`, verbatim.
///
/// **Why the manifest is the origin and this file derives.** The same number
/// used to be written by hand in three places — twice in the `version` arm
/// below, once in the manifest, and once as the minimum the agent-facing
/// document states — and copies like that drift because they are edited one at a
/// time. Exactly one of them cannot be derived: `npm publish` reads
/// `npm/package.json`, and nothing can make it read a Zig constant. So the
/// manifest is the origin, this is a read of it, and there is no second place to
/// edit.
///
/// `@embedFile` of an anonymous import rather than a path, for the reason
/// `skill_doc.zig` gives about the skill document: the file lives outside this
/// module's root, and `build.zig` wires it in.
const package_json = @embedFile("terminus_package_json");

/// A three-component version, ordered numerically.
///
/// **Why not `std.mem.order`.** `0.1.10` sorts *below* `0.1.9` as bytes — the
/// third character is `1` against `9` — so a `>=` written over strings reads the
/// newer build as the older one. That is not hypothetical in this tree:
/// `git tag -l | tail -5` hid `v0.1.10` for exactly that reason and produced a
/// reported claim that the release had never been tagged, in the same session
/// that had already used its commit. The gate in `version_test.zig` pins both
/// halves — that this ordering gets it right, and that the byte ordering gets it
/// wrong — so nobody can "simplify" one into the other.
pub const Version = struct {
    major: u32,
    minor: u32,
    patch: u32,

    /// One named error per way the text can fail to be a version, so a refusal
    /// says which reading broke rather than that "the version is wrong".
    pub const ParseError = error{
        VersionComponentEmpty,
        VersionComponentNotANumber,
        VersionComponentTooLarge,
        VersionNotThreeComponents,
    };

    /// `major.minor.patch`, decimal digits and nothing else.
    ///
    /// Deliberately narrow, and narrower than `std.fmt.parseInt`: that accepts a
    /// leading `+` and `_` digit separators, so it would read `1_0` as ten. A
    /// version silently read as a different number is worse than a refusal.
    ///
    /// A pre-release suffix (`0.2.0-rc.1`) is refused rather than ordered.
    /// Inventing an ordering for a shape this tree has never released would be
    /// inventing the answer to the question the caller asked; every release here
    /// has been a plain triple, and a build that stops being one should say so.
    pub fn parse(text: []const u8) ParseError!Version {
        var parts = std.mem.splitScalar(u8, text, '.');
        var out: [3]u32 = undefined;
        for (&out) |*slot| {
            slot.* = try component(parts.next() orelse return error.VersionNotThreeComponents);
        }
        if (parts.next() != null) return error.VersionNotThreeComponents;
        return .{ .major = out[0], .minor = out[1], .patch = out[2] };
    }

    fn component(text: []const u8) ParseError!u32 {
        if (text.len == 0) return error.VersionComponentEmpty;
        var n: u32 = 0;
        for (text) |c| {
            if (c < '0' or c > '9') return error.VersionComponentNotANumber;
            n = std.math.mul(u32, n, 10) catch return error.VersionComponentTooLarge;
            n = std.math.add(u32, n, c - '0') catch return error.VersionComponentTooLarge;
        }
        return n;
    }

    pub fn order(a: Version, b: Version) std.math.Order {
        if (a.major != b.major) return std.math.order(a.major, b.major);
        if (a.minor != b.minor) return std.math.order(a.minor, b.minor);
        return std.math.order(a.patch, b.patch);
    }

    /// Whether this version can honour a document that states `floor` as its
    /// minimum. Equal satisfies, and newer satisfies — a binary ahead of what a
    /// document asks for is the normal case, not a mismatch.
    pub fn atLeast(a: Version, floor: Version) bool {
        return a.order(floor) != .lt;
    }

    /// `{f}`, for the diagnostics that name a version they were handed rather
    /// than this build's own.
    pub fn format(v: Version, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("{d}.{d}.{d}", .{ v.major, v.minor, v.patch });
    }
};

/// The version this build reports, as the manifest spells it.
pub const version_string = packageVersion(package_json);

/// The same, ordered. A manifest whose version is not `major.minor.patch` fails
/// the build here rather than being reported as whatever it happens to be: there
/// is no useful runtime behaviour for "this binary does not know how old it is".
pub const version: Version = Version.parse(version_string) catch |err| @compileError(
    "npm/package.json's \"version\" is \"" ++ version_string ++
        "\", which is not major.minor.patch: " ++ @errorName(err),
);

/// The `"version"` string out of a package manifest, at compile time.
///
/// Not a JSON parse — `std.json` wants an allocator and the only field wanted is
/// one string. What it does insist on is that the file holds exactly *one*
/// `"version"` key: with two, which one is the origin would depend on byte
/// order, which is the failure this whole arrangement exists to remove.
fn packageVersion(comptime json: []const u8) []const u8 {
    comptime {
        @setEvalBranchQuota(200_000);
        const key = "\"version\"";
        const count = std.mem.count(u8, json, key);
        if (count != 1) @compileError(std.fmt.comptimePrint(
            "npm/package.json holds {d} \"version\" keys; the version origin has to be exactly one",
            .{count},
        ));
        var i = skipSpace(json, std.mem.indexOf(u8, json, key).? + key.len);
        if (i >= json.len or json[i] != ':')
            @compileError("npm/package.json: \"version\" is not followed by ':'");
        i = skipSpace(json, i + 1);
        if (i >= json.len or json[i] != '"')
            @compileError("npm/package.json: \"version\"'s value is not a string");
        const start = i + 1;
        const end = std.mem.indexOfScalarPos(u8, json, start, '"') orelse
            @compileError("npm/package.json: \"version\"'s string is never closed");
        return json[start..end];
    }
}

fn skipSpace(comptime s: []const u8, comptime from: usize) usize {
    var i = from;
    while (i < s.len and (s[i] == ' ' or s[i] == '\t' or s[i] == '\r' or s[i] == '\n')) i += 1;
    return i;
}

const Args = []const []const u8;
const Handler = *const fn (*Cli.Ctx, Args) anyerror!void;
const Command = struct { summary: []const u8, run: Handler };

fn command(summary: []const u8, run: Handler) Command {
    return .{ .summary = summary, .run = run };
}

fn withVerb(comptime run: anytype, comptime verb: anytype) Handler {
    return struct {
        fn call(ctx: *Cli.Ctx, args: Args) anyerror!void {
            try run(ctx, verb, args);
        }
    }.call;
}

// Field names are the CLI spellings shared by lookup, routing and help.
const commands = .{
    .server = command("manage server resources           (add/ls/show/rm)", @import("cmd_server.zig").run),
    .key = command("manage SSH keys                   (add/ls/rm)", @import("cmd_key.zig").run),
    .memory = command("per-server/session agent memory   (add/ls/show/rm)", @import("cmd_memory.zig").run),
    .fact = command("machine-readable key/value facts  (set/get/ls/rm)", @import("cmd_fact.zig").run),
    .workspace = command("per-server default remote cwd     (set/show/clear)", @import("cmd_workspace.zig").run),
    .session = command("manage remote tmux sessions       (new/ls/rm)", @import("cmd_session.zig").run),
    .exec = command("run a remote command, wait for it (sync; <server> or <server>:<sess>)", @import("cmd_exec.zig").run),
    .run = command("start a tracked background job    (--name; needs tmux)", @import("cmd_job.zig").runCmd),
    .job = command("manage jobs                       (ls/status/read/kill/rm)", @import("cmd_job.zig").jobCmd),
    .request = command("inspect and settle operations     (ls/show/receipt/reconcile)", @import("cmd_request.zig").run),
    .audit = command("native helper-enforced read-only checks", @import("cmd_audit.zig").run),
    .cleanup = command("manifest-based remote deletion       (dry-run/apply by plan hash)", @import("cmd_cleanup.zig").run),
    .plan = command("persistent fail-stop plan phases", @import("cmd_plan.zig").run),
    .tunnel = command("pinned direct stdio TCP tunnel", @import("cmd_tunnel.zig").run),
    .shell = command("interactive remote login shell   (real TTY; not persistent)", withVerb(@import("cmd_attach.zig").run, .shell)),
    .attach = command("attach to a remote tmux session  (persistent; agent-visible)", withVerb(@import("cmd_attach.zig").run, .attach)),
    .read = command("read session output by cursor", withVerb(@import("cmd_read_write.zig").run, .read)),
    .write = command("write input into a session", withVerb(@import("cmd_read_write.zig").run, .write)),
    .push = command("upload a file over SCP", withVerb(@import("cmd_transfer.zig").run, .push)),
    .pull = command("download a file over SCP", withVerb(@import("cmd_transfer.zig").run, .pull)),
    .sync = command("recursive directory transfer      (push/pull; tar+md5)", @import("cmd_sync.zig").run),
    .doctor = command("probe remote environment capabilities", @import("cmd_doctor.zig").run),
    .docker = command("container state and health wait     (inspect/wait; typed, no prose)", @import("cmd_docker.zig").run),
    .handoff = command("everything in flight on a host     (offline; per-section source/observedAt)", @import("cmd_handoff.zig").run),
    .history = command("local record of push/pull/sync    (audit trail: request ls)", @import("cmd_history.zig").run),
    .@"export" = command("dump all servers+memories+facts as JSON", @import("cmd_export_import.zig").exportCmd),
    .import = command("merge an export (dry-run plan, conflict strategies)", @import("cmd_export_import.zig").importCmd),
    .setup = command("install the Terminus skill into coding agents", @import("cmd_setup.zig").run),
    .daemon = command("connection daemon lifecycle       (status/stop/run)", @import("cmd_daemon.zig").run),
    .help = command("show command help", printHelp),
    .version = command("show the installed version", printVersion),
};

pub const TopCommand = std.meta.FieldEnum(@TypeOf(commands));

fn topCommand(arg: []const u8) ?TopCommand {
    if (std.mem.eql(u8, arg, "--version") or std.mem.eql(u8, arg, "-v")) return .version;
    return std.meta.stringToEnum(TopCommand, arg);
}

fn printHelp(ctx: *Cli.Ctx, _: Args) !void {
    try ctx.out.print("Terminus - agent-friendly persistent remote shell.\n\nusage: terminus <command> [...]\n\n", .{});
    inline for (comptime std.meta.fieldNames(@TypeOf(commands))) |name| {
        try ctx.out.print("  {s:<10} {s}\n", .{ name, @field(commands, name).summary });
    }
    try ctx.out.print("\nGlobal flags (any position): --json (stable machine output), --db <path>.\nVersion: terminus version | terminus --version | terminus -v.\n", .{});
}

fn printVersion(ctx: *Cli.Ctx, _: Args) !void {
    switch (ctx.out.format) {
        .json => try ctx.out.json(.{
            .ok = true,
            .version = version_string,
            .skillRequires = Setup.embedded_requirement_string,
            .skillSatisfied = Setup.embeddedSatisfied(),
        }),
        .human => {
            try ctx.out.print("terminus {s}\n", .{version_string});
            // The document tells its reader to run `terminus version` when a
            // flag it describes is rejected, so this is where that question
            // gets answered — and it is answered offline, which `doctor`
            // could not do: that verb needs a host before it can say
            // anything. Silent when the pair is fine, which is every
            // released build.
            if (!Setup.embeddedSatisfied()) try ctx.out.print(
                "the agent skill document in this binary requires terminus >= {s}, " ++
                    "which this build is not; 'terminus setup' will refuse to install it\n",
                .{Setup.embedded_requirement_string},
            );
        },
    }
}

pub fn dispatchCommand(ctx: *Cli.Ctx, args: Args) !void {
    if (args.len == 0) return printHelp(ctx, args);
    const selected = topCommand(args[0]) orelse
        Cli.fail("unknown command '{s}'; run 'terminus help'", .{args[0]});
    switch (selected) {
        inline else => |tag| try @field(commands, @tagName(tag)).run(ctx, args[1..]),
    }
}

test "version command accepts conventional top-level aliases" {
    const t = std.testing;
    try t.expectEqual(TopCommand.version, topCommand("version").?);
    try t.expectEqual(TopCommand.version, topCommand("--version").?);
    try t.expectEqual(TopCommand.version, topCommand("-v").?);
    try t.expectEqual(@as(?TopCommand, null), topCommand("-V"));
}

test {
    // Taking every handler from the registry includes its module's tests.
    inline for (comptime std.meta.fieldNames(@TypeOf(commands))) |name| _ = @field(commands, name).run;
    _ = @import("cmd_attach_test.zig");
    _ = @import("version_test.zig");
}
