const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const assert = std.debug.assert;

const IO = std.Io;
const IP_Address = IO.net.IpAddress;
const PosixAddress = IO.Threaded.PosixAddress;
const address_to_posix = IO.Threaded.addressToPosix;

const errno_as_error = @import("utils.zig").errno_as_error;
const OsError = @import("utils.zig").OsError;

pub fn setup_server_socket(address: IP_Address, listen_backlog: u32, defer_accept_timeout_sec: ?c_int) OsError!linux.fd_t {
    // TODO: use multipath TCP ?
    // const address: IP_Address = try .parse(ip_address, port);
    const socket_fd_result = switch (address) {
        .ip4 => linux.socket(linux.AF.INET, linux.SOCK.STREAM, 0),
        .ip6 => linux.socket(linux.AF.INET6, linux.SOCK.STREAM, 0),
    };
    if (linux.errno(socket_fd_result) != .SUCCESS) {
        return errno_as_error(linux.errno(socket_fd_result));
    }
    const server_socket: linux.fd_t = @intCast(socket_fd_result);
    errdefer close_socket(server_socket);
    assert(server_socket > 2);

    try posix.setsockopt(server_socket, linux.SOL.SOCKET, linux.SO.REUSEADDR, &std.mem.toBytes(@as(c_int, 1)));

    if (defer_accept_timeout_sec) |timeout_sec| {
        assert(timeout_sec >= 0);
        try posix.setsockopt(server_socket, linux.IPPROTO.TCP, linux.TCP.DEFER_ACCEPT, &std.mem.toBytes(timeout_sec));
    }

    var posix_address: PosixAddress = undefined;
    const address_len = address_to_posix(&address, &posix_address);

    const bind_result = linux.bind(server_socket, &posix_address.any, address_len);
    if (linux.errno(bind_result) != .SUCCESS) {
        return errno_as_error(linux.errno(bind_result));
    }
    const listen_result = linux.listen(server_socket, listen_backlog);
    if (linux.errno(listen_result) != .SUCCESS) {
        return errno_as_error(linux.errno(listen_result));
    }
    return server_socket;
}

pub fn get_peer_name(socket: linux.fd_t, comptime T: enum { ipv4, ipv6 }) if (T == .ipv4) posix.sockaddr.in else posix.sockaddr.in6 {
    assert(socket > 2);
    var address = switch (T) {
        .ipv4 => std.mem.zeroInit(posix.sockaddr.in, .{}),
        .ipv6 => std.mem.zeroInit(posix.sockaddr.in6, .{}),
    };
    var addrlen: u32 = switch (T) {
        .ipv4 => @sizeOf(posix.sockaddr.in),
        .ipv6 => @sizeOf(posix.sockaddr.in6),
    };
    posix.getpeername(
        socket,
        @ptrCast(@alignCast(&address)), // NOTE: alignOf(sockaddr.in) > alignOf(sockaddr), thus: &sockaddr.in ≡ 0 [alignOf(sockaddr)]
        &addrlen,
    ) catch |err| {
        std.debug.panic("get_peer_name({d}, {any}): invalid error: {any}", .{ socket, T, err });
    };

    assert(addrlen == @sizeOf(@TypeOf(address)));
    return address;
}

pub fn ipv6_from_ipv4(addr: u32) u128 {
    return 0xFFFF_00_00_00_00 | @as(u128, addr);
}

pub fn is_ipv4_compatible(addr: u128) bool {
    return (addr >> 32) == 0 and (addr > 1);
}

pub fn is_ipv4_mapped(addr: u128) bool {
    const mask = 0xFFFF;
    return ((addr >> 32) == mask);
}

pub fn unmap_ipv4_mapped_ipv6(addr: u128) u32 {
    assert(is_ipv4_mapped(addr));
    const mask = 0xFFFF_00_00_00_00;
    return @intCast(addr ^ mask);
}

pub fn is_private_ipv4_address(ip: u32) bool {
    const address: [4]u8 = std.mem.toBytes(ip);
    return (address[0] == 10) or
        (address[0] == 172 and address[1] & 0xf0 == 16) or
        (address[0] == 192 and address[1] == 168);
}

pub fn is_loopback_ipv4_address(ip: u32) bool {
    const address: [4]u8 = std.mem.toBytes(ip);
    return address[0] == 127;
}

pub fn get_socket_type(socket: linux.fd_t) OsError!u32 {
    assert(socket > 2);
    var socket_type: c_int = 0;
    var option_len: linux.socklen_t = @sizeOf(c_int);
    const get_option_result = linux.getsockopt(socket, linux.SOL.SOCKET, linux.SO.TYPE, @ptrCast(&socket_type), &option_len);
    if (linux.errno(get_option_result) != .SUCCESS)
        return errno_as_error(linux.errno(get_option_result));

    assert(socket_type >= 0 and socket_type <= std.math.maxInt(u32));
    return @intCast(socket_type);
}

pub fn ip_address_from_posix_address(posix_address: *const PosixAddress) u128 {
    return switch (posix_address.any.family) {
        linux.AF.INET => @as(u128, posix_address.in.addr),
        linux.AF.INET6 => std.mem.readInt(u128, &posix_address.in6.addr, .big), // TODO: test the endianess.
        else => unreachable,
    };
}

pub fn port_from_posix_address(posix_address: *const PosixAddress) u16 {
    const port: u16 = switch (posix_address.any.family) {
        linux.AF.INET => posix_address.in.port,
        linux.AF.INET6 => posix_address.in6.port,
        else => unreachable,
    };
    assert(port != 0); // Actually a valid port number that we don't support in the proxy.
    return port;
}

pub fn address_size_from_posix_address(posix_address: *const PosixAddress) u32 {
    return switch (posix_address.any.family) {
        linux.AF.INET => @sizeOf(linux.sockaddr.in),
        linux.AF.INET6 => @sizeOf(linux.sockaddr.in6),
        else => unreachable,
    };
}

pub fn equal_posix_addresses(a: *const PosixAddress, b: *const PosixAddress) bool {
    if (!same_address(a, b)) return false;
    return a.in.port == a.in.port;
}

// Returns true when both ips match. Doesn't include port in the check.
pub fn same_address(a: *const PosixAddress, b: *const PosixAddress) bool {
    if (a.any.family != b.any.family) return false;
    return switch (a.any.family) {
        linux.AF.INET => a.in.addr == b.in.addr,
        linux.AF.INET6 => std.mem.eql(u8, &a.in6.addr, &b.in6.addr),
        else => unreachable,
    };
}

pub fn connect_socket(socket: linux.fd_t, posix_address: PosixAddress) OsError!void {
    assert(socket > 2);
    const connect_result = switch (posix_address.any.family) {
        linux.AF.INET => linux.connect(socket, &posix_address.any, @sizeOf(linux.sockaddr.in)),
        linux.AF.INET6 => linux.connect(socket, &posix_address.any, @sizeOf(linux.sockaddr.in6)),
        else => unreachable,
    };
    if (linux.errno(connect_result) != .SUCCESS) {
        return errno_as_error(linux.errno(connect_result));
    }
}

pub fn create_socket(family: enum { ipv4, ipv6 }, protocol: enum { tcp, udp }) OsError!linux.fd_t {
    const address_family: u32 = switch (family) {
        .ipv4 => linux.AF.INET,
        .ipv6 => linux.AF.INET6,
    };
    const socket_type: u32 = switch (protocol) {
        .tcp => linux.SOCK.STREAM,
        .udp => linux.SOCK.DGRAM,
    };
    const socket_fd_result = linux.socket(address_family, socket_type, 0);
    if (linux.errno(socket_fd_result) != .SUCCESS) {
        return errno_as_error(linux.errno(socket_fd_result));
    }
    const socket: linux.fd_t = @intCast(socket_fd_result);
    assert(socket > 2);
    return socket;
}

pub fn close_socket(socket: linux.fd_t) void {
    assert(socket > 2);
    const close_result = linux.errno(linux.close(socket));
    assert(close_result == .SUCCESS or close_result == .INTR);
}

pub fn bind_socket(socket: linux.fd_t, ip_address: *const IP_Address) OsError!void {
    assert(socket > 2);
    var posix_address: PosixAddress = undefined;
    _ = address_to_posix(ip_address, &posix_address);
    return bind_socket2(socket, &posix_address);
}

pub fn bind_socket2(socket: linux.fd_t, posix_address: *const PosixAddress) OsError!void {
    assert(socket > 2);
    const address_len: linux.socklen_t = switch (posix_address.any.family) {
        linux.AF.INET => @sizeOf(linux.sockaddr.in),
        linux.AF.INET6 => @sizeOf(linux.sockaddr.in6),
        else => unreachable,
    };
    const bind_result = linux.bind(socket, &posix_address.any, address_len);
    if (linux.errno(bind_result) != .SUCCESS) {
        return errno_as_error(linux.errno(bind_result));
    }
}

/// Returns the local socket's port as little endian.
pub fn get_socket_port(socket: linux.fd_t) OsError!u16 {
    assert(socket > 2);
    var bind_address: PosixAddress = undefined;
    var address_len: linux.socklen_t = @sizeOf(linux.sockaddr.in6);
    const sockname_result = linux.getsockname(socket, &bind_address.any, &address_len);
    if (linux.errno(sockname_result) != .SUCCESS) {
        return errno_as_error(linux.errno(sockname_result));
    }
    return std.mem.bigToNative(u16, bind_address.in.port); // This is a legal access.
}

pub fn setsockopt(socket: linux.fd_t, level: i32, option_name: u32, option_value: []const u8) OsError!void {
    assert(socket > 2);
    const setsocket_result = linux.setsockopt(socket, level, option_name, option_value.ptr, @intCast(option_value.len));
    if (linux.errno(setsocket_result) != .SUCCESS) {
        return errno_as_error(linux.errno(setsocket_result));
    }
}

pub fn posix_address_size(posix_address: *const PosixAddress) u8 {
    return switch (posix_address.any.family) {
        linux.AF.INET => @sizeOf(linux.sockaddr.in),
        linux.AF.INET6 => @sizeOf(linux.sockaddr.in6),
        else => unreachable,
    };
}

pub const cmsg_align = @sizeOf(c_long);

/// Taken from zig 0.17
/// Utility Functions for interacting with POSIX socket control messages.
/// See also https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/sys_socket.h.html
pub const cmsg = struct {
    const cmsghdr = linux.cmsghdr;

    /// Equivalent to `CMSG_SPACE` in C.
    pub fn space(data_len: usize) usize {
        return std.mem.alignForward(usize, @sizeOf(cmsghdr), cmsg_align) +
            std.mem.alignForward(usize, data_len, cmsg_align);
    }

    /// Equivalent to `CMSG_LEN` in C.
    pub fn len(data_len: @FieldType(cmsghdr, "len")) @TypeOf(data_len) {
        return std.mem.alignForward(@TypeOf(data_len), @sizeOf(cmsghdr), cmsg_align) + data_len;
    }

    /// Equivalent to `CMSG_DATA` in C.
    pub fn data(header: *align(cmsg_align) cmsghdr) []align(cmsg_align) u8 {
        const bytes: [*]u8 = @ptrCast(header);
        return @alignCast(bytes[0..header.len][std.mem.alignForward(usize, @sizeOf(cmsghdr), cmsg_align)..]);
    }

    /// Equivalent to `CMSG_FIRSTHDR` and `CMSG_NXTHDR` in C.
    pub const ControlMessageIterator = struct {
        control: []align(cmsg_align) u8,

        pub const Message = struct {
            header: *align(cmsg_align) cmsghdr,
            data: []align(cmsg_align) u8,
        };

        pub fn next(it: *ControlMessageIterator) ?Message {
            if (it.control.len < @sizeOf(cmsghdr)) return null;
            const header: *align(cmsg_align) cmsghdr = @ptrCast(it.control.ptr);
            if (it.control.len < header.len) return null;
            const next_header = std.mem.alignForward(usize, header.len, cmsg_align);
            if (it.control.len < next_header) {
                it.control = &.{};
            } else {
                it.control = @alignCast(it.control[next_header..]);
            }
            return .{ .header = header, .data = data(header) };
        }
    };
};
