const std = @import("std");
const builtin = @import("builtin");

const Terminus = @import("Terminus");
const Cli = Terminus.Cli;

// Not exposed by std; needed to render UTF-8 (our own text and remote
// command output) correctly on consoles whose default codepage is not
// UTF-8 (e.g. GBK cp936 on Chinese Windows).
extern "kernel32" fn SetConsoleOutputCP(wCodePageID: c_uint) callconv(.winapi) c_int;

pub fn main(init: std.process.Init) !void {
    if (builtin.os.tag == .windows) {
        // Console-wide setting; affects only this console session. Redirected
        // output (pipes/files) is unaffected either way.
        _ = SetConsoleOutputCP(65001); // CP_UTF8
    }

    // Lives as long as the process; freed automatically on exit.
    const arena: std.mem.Allocator = init.arena.allocator();
    const raw_args = try init.minimal.args.toSlice(arena);
    const io = init.io;

    var stdout_buffer: [4096]u8 = undefined;
    // Streaming mode: stdout may be a pipe/console, which positional
    // writes would clobber from offset 0.
    var stdout_writer = std.Io.File.stdout().writerStreaming(io, &stdout_buffer);

    var out: Cli.Output = .{ .writer = &stdout_writer.interface };
    var ctx: Cli.Ctx = .{
        .io = io,
        .arena = arena,
        .environ = init.environ_map,
        .out = &out,
        .now = nowSeconds(io),
    };
    Cli.setActiveCtx(&ctx);

    // Keep installed agent skills in sync with this binary's embedded
    // copy (npm upgrades don't re-run `terminus setup`).
    Cli.Setup.autoRefresh(&ctx);

    var globals: Cli.Args.Globals = .{};
    var bad_name: []const u8 = "";
    const args = globals.extract(arena, raw_args[1..], &bad_name) catch |err| {
        if (globals.json) out.format = .json;
        Cli.failArg(err, bad_name);
    };
    if (globals.json) out.format = .json;
    ctx.db_override = globals.db;
    try Cli.Dispatch.dispatchCommand(&ctx, args);
    try out.flush();

    // 交互会话留下的读线程停在一次取消不掉的控制台读上,而从 `main` 正常
    // 返回会走 CRT 的 `exit` → `ExitProcess`,那会**等所有线程结束** ——
    // 于是进程要等到用户随手按一个键才真的退出。见 `Cli.exitProcess`。
    //
    // 非交互命令照常从这里返回,收尾一步不少。
    if (Terminus.Core.tty.Pump.hasOutstandingReader()) Terminus.Core.tty.Console.exitNow(0);
}

fn nowSeconds(io: std.Io) i64 {
    const ts = std.Io.Timestamp.now(io, .real);
    return @intCast(@divTrunc(ts.nanoseconds, std.time.ns_per_s));
}
