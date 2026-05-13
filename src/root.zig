//! lrm — library: parsing + line removal.
//!
//! Pure functions live here; I/O glue and argv handling are in main.zig.
//! Targets Zig 0.16, so anything that touches the filesystem takes an
//! explicit `std.Io` (see the "I/O as an Interface" change for context).

const std = @import("std");
const Io = std.Io;

pub const PathLine = struct {
    /// Borrowed from the input slice — do not outlive it.
    path: []const u8,
    /// 1-based line number, as produced by ssh / editors / grep.
    line: usize,
};

pub const ParseError = error{
    MissingColon,
    EmptyPath,
    InvalidLineNumber,
    ZeroLine,
};

pub const DeleteError = error{
    ZeroLine,
    LineOutOfRange,
};

// ---------------------------------------------------------------------------
// Public API — implementations live below the tests.
// ---------------------------------------------------------------------------

/// Parse "/path/to/file:131" into a PathLine. The returned `path` slice
/// borrows from `input`. Line numbers are 1-based; line 0 is rejected.
pub fn parsePathLine(input: []const u8) ParseError!PathLine {
    const trimmed = std.mem.trim(u8, input, &std.ascii.whitespace);
    const colon = std.mem.lastIndexOfScalar(u8, trimmed, ':') orelse
        return error.MissingColon;
    if (colon == 0) return error.EmptyPath;
    const path = trimmed[0..colon];
    const line_str = trimmed[colon + 1 ..];
    if (line_str.len == 0) return error.InvalidLineNumber;
    const line = std.fmt.parseInt(usize, line_str, 10) catch
        return error.InvalidLineNumber;
    if (line == 0) return error.ZeroLine;
    return .{ .path = path, .line = line };
}

/// Scan `haystack` for OpenSSH's "Offending <type> key in <path>:<line>"
/// message and return the parsed location. Returns null if not found.
pub fn findOffendingFromSshError(haystack: []const u8) ?PathLine {
    const marker = " key in ";
    var lines = std.mem.splitScalar(u8, haystack, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, &std.ascii.whitespace);
        if (!std.mem.startsWith(u8, line, "Offending ")) continue;
        const idx = std.mem.indexOf(u8, line, marker) orelse continue;
        const tail = line[idx + marker.len ..];
        return parsePathLine(tail) catch continue;
    }
    return null;
}

/// Remove 1-based `line` from the file at `path`. Writes via an unnamed
/// temp file in the same directory and links/replaces it over the target
/// so the operation is atomic on POSIX filesystems.
pub fn deleteLineFromFile(
    allocator: std.mem.Allocator,
    io: Io,
    path: []const u8,
    line: usize,
) !void {
    if (line == 0) return error.ZeroLine;

    const max_bytes: usize = 64 * 1024 * 1024;
    const contents = try Io.Dir.cwd().readFileAlloc(
        io,
        path,
        allocator,
        .limited(max_bytes),
    );
    defer allocator.free(contents);

    const range = try findLineByteRange(contents, line);

    const dir_path = Io.Dir.path.dirname(path) orelse ".";
    const basename = Io.Dir.path.basename(path);
    var dir = try Io.Dir.cwd().openDir(io, dir_path, .{});
    defer dir.close(io);

    var af = try dir.createFileAtomic(io, basename, .{ .replace = true });
    defer af.deinit(io);

    var write_buf: [4096]u8 = undefined;
    var fw = af.file.writer(io, &write_buf);
    const w = &fw.interface;
    try w.writeAll(contents[0..range.start]);
    try w.writeAll(contents[range.end..]);
    try w.flush();
    try af.replace(io);
}

/// Byte range `[start, end)` of `line` (1-based) within `contents`,
/// inclusive of the trailing '\n' if present.
fn findLineByteRange(contents: []const u8, line: usize) DeleteError!struct {
    start: usize,
    end: usize,
} {
    if (line == 0) return error.ZeroLine;

    var line_start: usize = 0;
    var current: usize = 1;
    var i: usize = 0;
    while (i < contents.len and current < line) : (i += 1) {
        if (contents[i] == '\n') {
            current += 1;
            line_start = i + 1;
        }
    }
    if (current < line) return error.LineOutOfRange;
    if (line_start == contents.len) return error.LineOutOfRange;

    var line_end: usize = line_start;
    while (line_end < contents.len and contents[line_end] != '\n') : (line_end += 1) {}
    if (line_end < contents.len) line_end += 1; // consume the newline

    return .{ .start = line_start, .end = line_end };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "parsePathLine: simple path and line" {
    const pl = try parsePathLine("/Users/harald/.ssh/known_hosts:131");
    try testing.expectEqualStrings("/Users/harald/.ssh/known_hosts", pl.path);
    try testing.expectEqual(@as(usize, 131), pl.line);
}

test "parsePathLine: trailing whitespace is ignored" {
    const pl = try parsePathLine("  ./file.txt:7\n");
    try testing.expectEqualStrings("./file.txt", pl.path);
    try testing.expectEqual(@as(usize, 7), pl.line);
}

test "parsePathLine: path containing colon uses last colon" {
    const pl = try parsePathLine("weird:path:42");
    try testing.expectEqualStrings("weird:path", pl.path);
    try testing.expectEqual(@as(usize, 42), pl.line);
}

test "parsePathLine: missing colon" {
    try testing.expectError(error.MissingColon, parsePathLine("nofile"));
}

test "parsePathLine: empty path" {
    try testing.expectError(error.EmptyPath, parsePathLine(":42"));
}

test "parsePathLine: non-numeric line" {
    try testing.expectError(error.InvalidLineNumber, parsePathLine("file:abc"));
}

test "parsePathLine: empty line number" {
    try testing.expectError(error.InvalidLineNumber, parsePathLine("file:"));
}

test "parsePathLine: line zero rejected" {
    try testing.expectError(error.ZeroLine, parsePathLine("file:0"));
}

test "findOffendingFromSshError: full ssh banner" {
    const ssh_output =
        \\@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
        \\@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @
        \\@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
        \\IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!
        \\Someone could be eavesdropping on you right now (man-in-the-middle attack)!
        \\It is also possible that a host key has just been changed.
        \\The fingerprint for the ED25519 key sent by the remote host is
        \\SHA256:hSQ+eiiKSGxr9hXs64cjdClQ+l3TV+bWghJP1gFm6WY.
        \\Please contact your system administrator.
        \\Add correct host key in /Users/harald/.ssh/known_hosts to get rid of this message.
        \\Offending ED25519 key in /Users/harald/.ssh/known_hosts:131
        \\Host key for spotifybox.local has changed and you have requested strict checking.
        \\Host key verification failed.
    ;
    const result = findOffendingFromSshError(ssh_output) orelse return error.TestExpectedFound;
    try testing.expectEqualStrings("/Users/harald/.ssh/known_hosts", result.path);
    try testing.expectEqual(@as(usize, 131), result.line);
}

test "findOffendingFromSshError: just the offending line" {
    const result = findOffendingFromSshError(
        "Offending RSA key in /tmp/hosts:9\n",
    ) orelse return error.TestExpectedFound;
    try testing.expectEqualStrings("/tmp/hosts", result.path);
    try testing.expectEqual(@as(usize, 9), result.line);
}

test "findOffendingFromSshError: ECDSA key type works too" {
    const result = findOffendingFromSshError(
        "Offending ECDSA key in /home/u/.ssh/known_hosts:2048",
    ) orelse return error.TestExpectedFound;
    try testing.expectEqualStrings("/home/u/.ssh/known_hosts", result.path);
    try testing.expectEqual(@as(usize, 2048), result.line);
}

test "findOffendingFromSshError: returns null when not found" {
    try testing.expectEqual(@as(?PathLine, null), findOffendingFromSshError(
        "Some unrelated output\nNo offending line here.\n",
    ));
}

test "findOffendingFromSshError: skips 'Add correct host key' decoy line" {
    const result = findOffendingFromSshError(
        "Add correct host key in /Users/harald/.ssh/known_hosts to get rid of this message.\n" ++
            "Offending ED25519 key in /Users/harald/.ssh/known_hosts:131\n",
    ) orelse return error.TestExpectedFound;
    try testing.expectEqual(@as(usize, 131), result.line);
}

test "findLineByteRange: middle line of three" {
    const r = try findLineByteRange("aaa\nbbb\nccc\n", 2);
    try testing.expectEqual(@as(usize, 4), r.start);
    try testing.expectEqual(@as(usize, 8), r.end);
}

test "findLineByteRange: first line" {
    const r = try findLineByteRange("aaa\nbbb\n", 1);
    try testing.expectEqual(@as(usize, 0), r.start);
    try testing.expectEqual(@as(usize, 4), r.end);
}

test "findLineByteRange: last line without trailing newline" {
    const r = try findLineByteRange("aaa\nbbb", 2);
    try testing.expectEqual(@as(usize, 4), r.start);
    try testing.expectEqual(@as(usize, 7), r.end);
}

test "findLineByteRange: out of range" {
    try testing.expectError(error.LineOutOfRange, findLineByteRange("aaa\n", 2));
    try testing.expectError(error.LineOutOfRange, findLineByteRange("", 1));
}

test "deleteLineFromFile: removes middle line" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const original = "alpha\nbravo\ncharlie\n";
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "hosts", .data = original });

    const real_path = try tmp.dir.realPathFileAlloc(testing.io, "hosts", testing.allocator);
    defer testing.allocator.free(real_path);

    try deleteLineFromFile(testing.allocator, testing.io, real_path, 2);

    const after = try tmp.dir.readFileAlloc(testing.io, "hosts", testing.allocator, .limited(1024));
    defer testing.allocator.free(after);
    try testing.expectEqualStrings("alpha\ncharlie\n", after);
}

test "deleteLineFromFile: removes first line" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.writeFile(testing.io, .{ .sub_path = "f", .data = "one\ntwo\nthree\n" });
    const real_path = try tmp.dir.realPathFileAlloc(testing.io, "f", testing.allocator);
    defer testing.allocator.free(real_path);

    try deleteLineFromFile(testing.allocator, testing.io, real_path, 1);

    const after = try tmp.dir.readFileAlloc(testing.io, "f", testing.allocator, .limited(1024));
    defer testing.allocator.free(after);
    try testing.expectEqualStrings("two\nthree\n", after);
}

test "deleteLineFromFile: removes last line preserving no-trailing-newline" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.writeFile(testing.io, .{ .sub_path = "f", .data = "one\ntwo\nthree" });
    const real_path = try tmp.dir.realPathFileAlloc(testing.io, "f", testing.allocator);
    defer testing.allocator.free(real_path);

    try deleteLineFromFile(testing.allocator, testing.io, real_path, 3);

    const after = try tmp.dir.readFileAlloc(testing.io, "f", testing.allocator, .limited(1024));
    defer testing.allocator.free(after);
    try testing.expectEqualStrings("one\ntwo\n", after);
}

test "deleteLineFromFile: line out of range" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.writeFile(testing.io, .{ .sub_path = "f", .data = "only\n" });
    const real_path = try tmp.dir.realPathFileAlloc(testing.io, "f", testing.allocator);
    defer testing.allocator.free(real_path);

    try testing.expectError(
        error.LineOutOfRange,
        deleteLineFromFile(testing.allocator, testing.io, real_path, 5),
    );

    const after = try tmp.dir.readFileAlloc(testing.io, "f", testing.allocator, .limited(1024));
    defer testing.allocator.free(after);
    try testing.expectEqualStrings("only\n", after);
}

test "deleteLineFromFile: line zero rejected" {
    try testing.expectError(
        error.ZeroLine,
        deleteLineFromFile(testing.allocator, testing.io, "/dev/null", 0),
    );
}
