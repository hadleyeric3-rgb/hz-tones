// Tiny HTTP server: raw Linux syscalls via std.os.linux. No libc, no std.net.
const std = @import("std");
const linux = std.os.linux;

const page = @embedFile("index.html");

const SockAddrIn = extern struct {
    family: u16 = 2, // AF_INET
    port: u16,
    addr: u32,
    zero: [8]u8 = @splat(0),
};

fn failed(rc: usize) bool {
    return @as(isize, @bitCast(rc)) < 0;
}

fn sendAll(fd: i32, data: []const u8) void {
    var off: usize = 0;
    while (off < data.len) {
        // 0x4000 = MSG_NOSIGNAL, so a closed browser tab can't kill the server
        const n = linux.sendto(fd, data.ptr + off, data.len - off, 0x4000, null, 0);
        if (failed(n) or n == 0) return;
        off += n;
    }
}

pub fn main() void {
    const s = linux.socket(2, 1, 0); // AF_INET, SOCK_STREAM
    if (failed(s)) {
        std.debug.print("socket failed\n", .{});
        return;
    }
    const fd: i32 = @intCast(s);

    const one = std.mem.toBytes(@as(c_int, 1));
    _ = linux.setsockopt(fd, 1, 2, &one, 4); // SOL_SOCKET, SO_REUSEADDR

    // 0x0100007f = 127.0.0.1 (this device only). Use 0 to allow other devices on your Wi-Fi.
    const addr = SockAddrIn{ .port = @byteSwap(@as(u16, 8080)), .addr = 0x0100007f };
    if (failed(linux.bind(fd, @ptrCast(&addr), @sizeOf(SockAddrIn)))) {
        std.debug.print("bind failed (is port 8080 busy?)\n", .{});
        return;
    }
    _ = linux.listen(fd, 16);
    std.debug.print("Serving on http://localhost:8080\n", .{});

    while (true) {
        const c = linux.accept4(fd, null, null, 0);
        if (failed(c)) continue;
        const cfd: i32 = @intCast(c);

        var req: [2048]u8 = undefined;
        _ = linux.read(cfd, &req, req.len);

        var hdr: [256]u8 = undefined;
        const head = std.fmt.bufPrint(
            &hdr,
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
            .{page.len},
        ) catch {
            _ = linux.close(cfd);
            continue;
        };
        sendAll(cfd, head);
        sendAll(cfd, page);
        _ = linux.close(cfd);
    }
}
