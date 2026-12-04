//! Hand-rolled CLI argument parsing: positionals, `--flag value`,
//! `--flag=value`, boolean flags, and a trailing `--` rest section.
const std = @import("std");
const Allocator = std.mem.Allocator;

// The same names drive runtime parsing and compile-time checks on command handlers.
const BooleanOption = enum {
    active,
    all,
    @"allow-helper-install",
    @"allow-tmux-install",
    append,
    apply,
    @"cleanup-candidates",
    containers,
    delete,
    detach,
    @"discard-evidence",
    @"dry-run",
    follow,
    force,
    @"from-cursor",
    @"from-helper",
    @"from-log",
    @"include-keys",
    json,
    login,
    mounts,
    @"no-clobber",
    @"no-daemon",
    @"no-enter",
    @"normalize-lf",
    raw,
    @"read-only",
    restart,
    @"resume",
    revoke,
    rotate,
    @"show-script",
    stdin,
    strict,
    @"trust-on-first-use",
};

const ValueOption = enum {
    @"argv-json",
    attempt,
    body,
    by,
    cmd,
    @"cmd-file",
    content,
    @"content-file",
    cursor,
    cwd,
    db,
    exclude,
    fingerprint,
    @"for",
    @"grace-ms",
    host,
    id,
    index,
    interpreter,
    interval,
    key,
    @"key-type",
    kind,
    largest,
    limit,
    lines,
    manifest,
    max,
    @"max-bytes",
    mode,
    name,
    note,
    @"observed-at",
    offset,
    only,
    out,
    override,
    passphrase,
    @"plan-sha",
    port,
    @"private-file",
    @"public-file",
    reason,
    resolved,
    script,
    sha256,
    shell,
    @"stdin-file",
    strategy,
    tags,
    timeout,
    to,
    user,
    @"verify-cmd",
    via,
};

comptime {
    for (std.meta.fieldNames(BooleanOption)) |name| {
        if (@hasField(ValueOption, name)) @compileError("ambiguous option: --" ++ name);
    }
}

pub const Parsed = struct {
    positionals: []const []const u8,
    flags: std.StringArrayHashMapUnmanaged([]const u8),
    bools: std.StringArrayHashMapUnmanaged(void),
    /// Arguments after a literal `--`, or null when absent.
    rest: ?[]const []const u8,

    pub fn flag(p: *const Parsed, comptime name: []const u8) ?[]const u8 {
        if (!@hasField(ValueOption, name)) @compileError("expected a value option: --" ++ name);
        return p.flags.get(name);
    }

    pub fn boolean(p: *const Parsed, comptime name: []const u8) bool {
        if (!@hasField(BooleanOption, name)) @compileError("expected a boolean option: --" ++ name);
        return p.bools.contains(name);
    }

    pub fn positional(p: *const Parsed, index: usize) ?[]const u8 {
        return if (index < p.positionals.len) p.positionals[index] else null;
    }

    /// The trailing command/content for exec/run/write/memory-add, from
    /// (in priority order): `--cmd`/`--content` "<string>", everything
    /// after `--`, or — because some shells (notably PowerShell) swallow a
    /// bare `--` — any positionals beyond the first `expected` ones.
    /// Returns null when none of the three provide anything.
    pub fn trailing(p: *const Parsed, arena: Allocator, expected_positionals: usize) !?[]const u8 {
        if (p.flag("cmd") orelse p.flag("content")) |explicit| {
            if (explicit.len == 0) return null;
            return explicit;
        }
        if (p.rest) |rest| {
            if (rest.len == 0) return null;
            return try std.mem.join(arena, " ", rest);
        }
        if (p.positionals.len > expected_positionals) {
            return try std.mem.join(arena, " ", p.positionals[expected_positionals..]);
        }
        return null;
    }
};

const OptionError = error{ MissingFlagValue, UnknownFlag, InvalidBoolean };
pub const ParseError = OptionError || Allocator.Error;

const Option = struct {
    name: []const u8,
    inline_value: ?[]const u8,

    fn from(arg: []const u8) ?Option {
        if (!std.mem.startsWith(u8, arg, "--") or arg.len == 2) return null;
        const body = arg[2..];
        if (std.mem.indexOfScalar(u8, body, '=')) |eq| {
            return .{ .name = body[0..eq], .inline_value = body[eq + 1 ..] };
        }
        return .{ .name = body, .inline_value = null };
    }

    const Kind = enum { boolean, text };
    const Value = union(Kind) { boolean: bool, text: []const u8 };

    fn kind(opt: Option) ?Kind {
        if (std.meta.stringToEnum(BooleanOption, opt.name) != null) return .boolean;
        if (std.meta.stringToEnum(ValueOption, opt.name) != null) return .text;
        return null;
    }

    fn read(opt: Option, args: []const []const u8, i: *usize) OptionError!Value {
        const option_kind = opt.kind() orelse return error.UnknownFlag;
        if (option_kind == .boolean) {
            const value = opt.inline_value orelse return .{ .boolean = true };
            if (std.mem.eql(u8, value, "true")) return .{ .boolean = true };
            if (std.mem.eql(u8, value, "false")) return .{ .boolean = false };
            return error.InvalidBoolean;
        }
        if (opt.inline_value) |value| return .{ .text = value };
        if (i.* + 1 >= args.len) return error.MissingFlagValue;
        const next = args[i.* + 1];
        if (std.mem.eql(u8, next, "--")) return error.MissingFlagValue;
        if (Option.from(next)) |other| {
            if (other.kind() != null) return error.MissingFlagValue;
        }
        i.* += 1;
        return .{ .text = next };
    }
};

pub fn parse(arena: Allocator, args: []const []const u8) ParseError!Parsed {
    var name: []const u8 = "";
    return parseDiagnosed(arena, args, &name);
}

pub fn parseDiagnosed(arena: Allocator, args: []const []const u8, bad_name: *[]const u8) ParseError!Parsed {
    var positionals: std.ArrayList([]const u8) = .empty;
    var parsed: Parsed = .{ .positionals = &.{}, .flags = .empty, .bools = .empty, .rest = null };
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--")) {
            parsed.rest = args[i + 1 ..];
            break;
        }
        const opt = Option.from(args[i]) orelse {
            try positionals.append(arena, args[i]);
            continue;
        };
        const value = opt.read(args, &i) catch |err| {
            bad_name.* = opt.name;
            return err;
        };
        switch (value) {
            .text => |s| try parsed.flags.put(arena, opt.name, s),
            .boolean => |enabled| {
                if (enabled) try parsed.bools.put(arena, opt.name, {}) else _ = parsed.bools.swapRemove(opt.name);
            },
        }
    }
    parsed.positionals = try positionals.toOwnedSlice(arena);
    return parsed;
}

pub const Globals = struct {
    json: bool = false,
    db: ?[]const u8 = null,

    /// Command selection needs positionals first; global options may appear anywhere before `--`.
    pub fn extract(globals: *Globals, arena: Allocator, args: []const []const u8, bad_name: *[]const u8) ParseError![]const []const u8 {
        var remaining: std.ArrayList([]const u8) = .empty;
        var failure: ?OptionError = null;
        var i: usize = 0;
        while (i < args.len) : (i += 1) {
            const start = i;
            if (std.mem.eql(u8, args[i], "--")) {
                try remaining.appendSlice(arena, args[i..]);
                break;
            }
            const opt = Option.from(args[i]) orelse {
                try remaining.append(arena, args[i]);
                continue;
            };
            const is_json = std.mem.eql(u8, opt.name, "json");
            const is_db = std.mem.eql(u8, opt.name, "db");
            if (remaining.items.len == 0 and !is_json and !is_db) {
                // Top-level aliases such as --version belong to the command dispatcher.
                try remaining.append(arena, args[i]);
                continue;
            }
            const value = opt.read(args, &i) catch |err| {
                // A trailing --json must still select the diagnostic's output format.
                if (failure == null) {
                    failure = err;
                    bad_name.* = opt.name;
                }
                continue;
            };
            if (is_json) {
                globals.json = value.boolean;
            } else if (is_db) {
                if (value.text.len == 0 and failure == null) {
                    failure = error.MissingFlagValue;
                    bad_name.* = opt.name;
                }
                globals.db = value.text;
            } else {
                try remaining.appendSlice(arena, args[start .. i + 1]);
            }
        }
        if (failure) |err| return err;
        return remaining.toOwnedSlice(arena);
    }
};

test parse {
    const t = std.testing;
    var arena_state = std.heap.ArenaAllocator.init(t.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const parsed = try parse(arena, &.{
        "add", "prod", "--host", "1.2.3.4", "--port=2222", "--json", "--", "echo", "hi",
    });
    try t.expectEqual(2, parsed.positionals.len);
    try t.expectEqualStrings("prod", parsed.positionals[1]);
    try t.expectEqualStrings("1.2.3.4", parsed.flag("host").?);
    try t.expectEqualStrings("2222", parsed.flag("port").?);
    try t.expect(parsed.boolean("json"));
    try t.expectEqual(2, parsed.rest.?.len);
}

test "trailing: --cmd, --, and bare positionals" {
    const t = std.testing;
    var arena_state = std.heap.ArenaAllocator.init(t.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Explicit --cmd wins.
    var p = try parse(arena, &.{ "prod", "--cmd", "uname -a" });
    try t.expectEqualStrings("uname -a", (try p.trailing(arena, 1)).?);

    // Standard -- form.
    p = try parse(arena, &.{ "prod", "--", "echo", "hi" });
    try t.expectEqualStrings("echo hi", (try p.trailing(arena, 1)).?);

    // Shell swallowed the --: extra positionals become the command.
    p = try parse(arena, &.{ "prod", "hostname" });
    try t.expectEqualStrings("hostname", (try p.trailing(arena, 1)).?);

    // Nothing given.
    p = try parse(arena, &.{"prod"});
    try t.expectEqual(null, try p.trailing(arena, 1));
}

test "boolean assignments and unknown options are validated before dispatch" {
    const t = std.testing;
    var arena_state = std.heap.ArenaAllocator.init(t.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const enabled = try parse(arena, &.{ "backup.json", "--dry-run=true" });
    try t.expect(enabled.boolean("dry-run"));
    const disabled = try parse(arena, &.{ "--dry-run", "--dry-run=false", "backup.json" });
    try t.expect(!disabled.boolean("dry-run"));
    try t.expectEqualStrings("backup.json", disabled.positional(0).?);
    var name: []const u8 = "";
    try t.expectError(error.InvalidBoolean, parseDiagnosed(arena, &.{"--dry-run="}, &name));
    try t.expectEqualStrings("dry-run", name);
    try t.expectError(error.UnknownFlag, parseDiagnosed(arena, &.{ "--dry-rnu", "ignored" }, &name));
    try t.expectEqualStrings("dry-rnu", name);
    try t.expectError(error.MissingFlagValue, parseDiagnosed(arena, &.{ "--host", "--dry-run" }, &name));
    try t.expectEqualStrings("host", name);
    const literal = try parse(arena, &.{ "--content", "--example", "--note=--json" });
    try t.expectEqualStrings("--example", literal.flag("content").?);
    try t.expectEqualStrings("--json", literal.flag("note").?);
}

test "global extraction preserves command values and the passthrough boundary" {
    const t = std.testing;
    var arena_state = std.heap.ArenaAllocator.init(t.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var globals: Globals = .{};
    var name: []const u8 = "";
    const args = try globals.extract(arena, &.{
        "--db", "a.db", "exec", "box", "--cmd=--json", "--json=true", "--db=b.db", "--", "--db", "--json=false", "--unknown",
    }, &name);
    try t.expect(globals.json);
    try t.expectEqualStrings("b.db", globals.db.?);
    try t.expectEqualDeep(@as([]const []const u8, &.{ "exec", "box", "--cmd=--json", "--", "--db", "--json=false", "--unknown" }), args);
    const version = try globals.extract(arena, &.{ "--json=false", "--version" }, &name);
    try t.expect(!globals.json);
    try t.expectEqualStrings("--version", version[0]);
    try t.expectError(error.UnknownFlag, globals.extract(arena, &.{ "import", "a.json", "--dry-rnu=true", "--json" }, &name));
    try t.expect(globals.json);
    try t.expectEqualStrings("dry-rnu", name);
    try t.expectError(error.MissingFlagValue, globals.extract(arena, &.{ "version", "--db=" }, &name));
    try t.expectEqualStrings("db", name);
}
