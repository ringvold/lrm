const std = @import("std");
const Io = std.Io;
const lrm = @import("lrm");

const max_stdin_bytes: usize = 1 * 1024 * 1024;

pub fn main(init: std.process.Init) !u8 {
    // 0.16 hands main an `Init` with gpa, io, args, and an arena — no manual
    // bootstrap of an Io.Threaded or argsAlloc needed.
    const allocator = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    var stderr_buf: [1024]u8 = undefined;
    var stderr_writer = Io.File.stderr().writer(io, &stderr_buf);
    const stderr = &stderr_writer.interface;
    defer stderr.flush() catch {};

    var stdout_buf: [1024]u8 = undefined;
    var stdout_writer = Io.File.stdout().writer(io, &stdout_buf);
    const stdout = &stdout_writer.interface;
    defer stdout.flush() catch {};

    // `--` introduces run-mode: everything after is the command to run.
    for (args[1..], 1..) |a, i| {
        if (std.mem.eql(u8, a, "--")) {
            if (i + 1 >= args.len) {
                try stderr.writeAll("lrm: `--` must be followed by a command to run.\n");
                return 2;
            }
            return runCommandMode(allocator, io, stdout, stderr, args[i + 1 ..]);
        }
    }

    if (args.len > 2) {
        try printUsage(stderr);
        return 2;
    }

    if (args.len == 2) {
        const arg = args[1];
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            try printUsage(stdout);
            return 0;
        }
        return runPathMode(allocator, io, stdout, stderr, arg);
    }

    return runPipeMode(allocator, io, stdout, stderr);
}

fn runPathMode(
    allocator: std.mem.Allocator,
    io: Io,
    stdout: *Io.Writer,
    stderr: *Io.Writer,
    arg: []const u8,
) !u8 {
    const pl = lrm.parsePathLine(arg) catch |err| {
        try stderr.print("lrm: could not parse '{s}': {s}\n", .{ arg, @errorName(err) });
        return 2;
    };

    if (!try confirm(io, stdout, stderr, pl)) {
        try stdout.writeAll("aborted.\n");
        return 1;
    }

    lrm.deleteLineFromFile(allocator, io, pl.path, pl.line) catch |err| {
        try stderr.print("lrm: failed to delete line: {s}\n", .{@errorName(err)});
        return 1;
    };
    try stdout.print("deleted {s}:{d}\n", .{ pl.path, pl.line });
    return 0;
}

fn runPipeMode(
    allocator: std.mem.Allocator,
    io: Io,
    stdout: *Io.Writer,
    stderr: *Io.Writer,
) !u8 {
    const stdin_file = Io.File.stdin();
    if (try stdin_file.isTty(io)) {
        try stderr.writeAll(
            \\lrm: no input. Either:
            \\  - pipe an ssh error:   ssh badhost |& lrm
            \\  - pass a path:line:    lrm /Users/me/.ssh/known_hosts:131
            \\
        );
        return 2;
    }

    var stdin_buf: [4096]u8 = undefined;
    var stdin_reader = stdin_file.reader(io, &stdin_buf);
    const input = try stdin_reader.interface.allocRemaining(
        allocator,
        .limited(max_stdin_bytes),
    );
    defer allocator.free(input);

    if (std.mem.trim(u8, input, &std.ascii.whitespace).len == 0) {
        try stderr.writeAll(
            \\lrm: stdin was empty. ssh writes its host-key warning to stderr, not stdout.
            \\     Try:  ssh badhost |& lrm        (zsh / bash 4+)
            \\           ssh badhost 2>&1 | lrm    (any POSIX shell)
            \\
        );
        return 1;
    }

    const pl = lrm.findOffendingFromSshError(input) orelse {
        try stderr.writeAll("lrm: no 'Offending ... key in <path>:<line>' line found in input.\n");
        return 1;
    };

    lrm.deleteLineFromFile(allocator, io, pl.path, pl.line) catch |err| {
        try stderr.print("lrm: failed to delete line: {s}\n", .{@errorName(err)});
        return 1;
    };
    try stdout.print("deleted {s}:{d}\n", .{ pl.path, pl.line });
    return 0;
}

fn runCommandMode(
    allocator: std.mem.Allocator,
    io: Io,
    stdout: *Io.Writer,
    stderr: *Io.Writer,
    argv: []const []const u8,
) !u8 {
    const max_output: usize = 1 * 1024 * 1024;
    const result = std.process.run(allocator, io, .{
        .argv = argv,
        .stdout_limit = .limited(max_output),
        .stderr_limit = .limited(max_output),
    }) catch |err| {
        try stderr.print("lrm: failed to run '{s}': {s}\n", .{ argv[0], @errorName(err) });
        return 2;
    };
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);

    // Forward the child's output so the user still sees what their command produced.
    try stdout.writeAll(result.stdout);
    try stdout.flush();
    try stderr.writeAll(result.stderr);
    try stderr.flush();

    // ssh writes its banner to stderr; scan there first.
    const found = lrm.findOffendingFromSshError(result.stderr) orelse
        lrm.findOffendingFromSshError(result.stdout);

    const pl = found orelse {
        return switch (result.term) {
            .exited => |c| c,
            else => 1,
        };
    };

    lrm.deleteLineFromFile(allocator, io, pl.path, pl.line) catch |err| {
        try stderr.print("lrm: failed to delete line: {s}\n", .{@errorName(err)});
        return 1;
    };
    try stdout.print("\nlrm: deleted {s}:{d}\n", .{ pl.path, pl.line });
    return 0;
}

fn confirm(
    io: Io,
    stdout: *Io.Writer,
    stderr: *Io.Writer,
    pl: lrm.PathLine,
) !bool {
    const stdin_file = Io.File.stdin();
    if (!try stdin_file.isTty(io)) {
        try stderr.writeAll("lrm: refusing to delete without a tty for confirmation.\n");
        return false;
    }
    try stdout.print("delete line {s}:{d}? [y/N] ", .{ pl.path, pl.line });
    try stdout.flush();

    var stdin_buf: [64]u8 = undefined;
    var stdin_reader = stdin_file.reader(io, &stdin_buf);
    const reply_raw = stdin_reader.interface.takeDelimiterExclusive('\n') catch return false;
    const reply = std.mem.trim(u8, reply_raw, &std.ascii.whitespace);
    return reply.len > 0 and (reply[0] == 'y' or reply[0] == 'Y');
}

fn printUsage(w: *Io.Writer) !void {
    try w.writeAll(
        \\lrm — remove a single line from a file.
        \\
        \\Usage:
        \\  lrm <path>:<line>          remove line N from file (asks to confirm)
        \\  <ssh-error> | lrm          parse "Offending ... key in PATH:LINE" from stdin and remove it
        \\  lrm -- <cmd> [args...]     run <cmd>, capture its stderr+stdout, remove offending line
        \\
        \\Examples:
        \\  lrm /Users/me/.ssh/known_hosts:131
        \\  ssh spotifybox.local |& lrm           (zsh / bash 4+; same as `2>&1 |`)
        \\  lrm -- ssh spotifybox.local           (no shell tricks needed)
        \\
    );
}
