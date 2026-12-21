const std = @import("std");
const sockz5 = @import("sockz5");
const builtin = @import("builtin");

const net = @import("net.zig");
const utils = @import("utils.zig");
const io_utils = @import("io_utils.zig");
const constants = @import("constants.zig");

const BufferPool = @import("buffer_pool.zig").BufferPool;
const ChunkPool = @import("chunk_pool.zig").ChunkPool;

const IO = std.Io;
const posix = std.posix;
const linux = std.os.linux;

const OsError = utils.OsError;
const IO_Uring = linux.IoUring;
const IP_Address = IO.net.IpAddress;
const PosixAddress = IO.Threaded.PosixAddress;
const Allocator = std.mem.Allocator;

const panic = std.debug.panic;
const assert = std.debug.assert;
const maybe = utils.maybe;
const errno_as_error = utils.errno_as_error;
const address_to_posix = IO.Threaded.addressToPosix;

const is_debug_mode = builtin.mode == .Debug or builtin.mode == .ReleaseSafe;

// NOTE: Only the `none` and `credentials` will be supported.
const AuthMethod = enum(u8) {
    none = 0,

    // https://en.wikipedia.org/wiki/Generic_Security_Services_Application_Programming_Interface
    gssapi = 1,

    // username and password
    credentials = 2,

    challenge_handshake_authentication_protocol = 3,

    challenge_response_authentication_method = 5,

    // There's little use case for this. If TLS is important to a proxy operator
    // they must wrap the entire connection in it rather than negotiate it.
    tls = 6,

    novell_directory_services_authentication = 7,

    // 3 .. 127 are assigned by IANA
    // 128 .. 254 are reserved for private methods
    unacceptable = 0xff,

    _, // Non exhaustive enum since the client could have some method we are not aware of.

    pub fn from_int(i: u8) ?AuthMethod {
        return std.enums.fromInt(AuthMethod, i) orelse null;
    }
};

const AuthNegotiationError = error{
    TooManyBytes, // Client specified a given count of methods but sent more data.
    NotEnoughBytes,
    InvalidSocksVersion,
    InvalidMethodsCount, // client sent `0 methods available` for example.
};

fn parse_auth_method_negotiation_request(buffer: []const u8) AuthNegotiationError![]const AuthMethod {
    assert(buffer.len > 0);
    if (buffer.len < auth_method_negotiation_request_message_min_size) return error.NotEnoughBytes;
    if (buffer.len > auth_method_negotiation_request_message_max_size) return error.TooManyBytes;

    if (buffer[0] != constants.socks_version) return error.InvalidSocksVersion;

    const methods_count: u8 = buffer[1];
    if (methods_count == 0) return error.InvalidMethodsCount;

    // NOTE: Should TooManyMethods be a distinct error ?
    const auth_methods: []const AuthMethod = std.mem.bytesAsSlice(AuthMethod, buffer[2..]);

    if (auth_methods.len > methods_count) return error.TooManyBytes;
    if (auth_methods.len < methods_count) return error.NotEnoughBytes;
    return auth_methods;
}

const CommandNegotiationError = error{
    TooManyBytes,
    NotEnoughBytes,

    InvalidSocksVersion,
    InvalidCommand,
    InvalidReservedByte,
    InvalidAddressType,

    InvalidDomainNameLength,
    InvalidDomainName,
    InvalidPort,
};

const CommandRequest = struct {
    command: Command,

    /// NOTE: The DST.PORT can be 0 for a few reasons:
    /// 1) UDP associate according to the RFC itself.
    /// 2) XMPP bytestreams. See: https://xmpp.org/extensions/xep-0065.html#direct-proto-establish
    destination_address: union(enum(u1)) {
        posix_address: PosixAddress,
        domain_name: struct {
            fqdn: []const u8,
            port: u16,
        },
    },

    fn address_type(command_request: *const CommandRequest) enum { ipv4, ipv6, domain_name } {
        return switch (command_request.destination_address) {
            .posix_address => |*posix_address| switch (posix_address.any.family) {
                linux.AF.INET => .ipv4,
                linux.AF.INET6 => .ipv6,
                else => unreachable,
            },
            .domain_name => .domain_name,
        };
    }

    /// Requires that name resolution be performed before calling this function.
    pub fn address_family(command_request: *const CommandRequest) u32 {
        return switch (command_request.ip_address_type()) {
            .ipv4 => linux.AF.INET,
            .ipv6 => linux.AF.INET6,
        };
    }

    /// Requires that name resolution be performed before calling this function.
    pub fn ip_address_type(command_request: *const CommandRequest) enum(u1) { ipv4, ipv6 } {
        switch (command_request.destination_address) {
            .posix_address => |*posix_address| return switch (posix_address.any.family) {
                linux.AF.INET => .ipv4,
                linux.AF.INET6 => .ipv6,
                else => unreachable,
            },
            else => unreachable,
        }
    }

    /// Requires that name resolution be performed before calling this function.
    /// TODO: get rid of this.
    pub fn destination_ip_address(command_request: *const CommandRequest) u128 {
        switch (command_request.destination_address) {
            .posix_address => |*posix_address| {
                return net.ip_address_from_posix_address(posix_address);
            },
            .domain_name => unreachable,
        }
    }

    pub fn destination_port(command_request: *const CommandRequest) u16 {
        return switch (command_request.destination_address) {
            .posix_address => |*posix_address| switch (posix_address.any.family) {
                linux.AF.INET => posix_address.in.port,
                linux.AF.INET6 => posix_address.in6.port,
                else => unreachable,
            },
            .domain_name => |*domain_info| domain_info.port,
        };
    }
};

/// TODO: implement.
/// https://en.wikipedia.org/wiki/Fully_qualified_domain_name#Definition
/// All valid domain names are valid as FQDNs.
fn is_valid_fully_qualified_domain_name(domain_name: []const u8) bool {
    _ = domain_name;
    return true;
}

fn parse_command_negotiation_request(buffer: []const u8) CommandNegotiationError!CommandRequest {
    assert(buffer.len > 0);
    if (buffer.len > command_negotiation_request_message_max_size) return error.TooManyBytes;
    if (buffer.len < command_negotiation_request_message_min_size) return error.NotEnoughBytes;

    // NOTE: Look into `command_negotiation_request_message_min_size` to know why i'm asserting with unreachable.
    var reader: IO.Reader = .fixed(buffer);
    const socks_version = reader.takeInt(u8, .native) catch unreachable;
    if (socks_version != constants.socks_version) return error.InvalidSocksVersion;

    const command_int = reader.takeInt(u8, .native) catch unreachable;
    const command = Command.from_int(command_int) orelse return error.InvalidCommand;

    const reserved_byte = reader.takeInt(u8, .native) catch unreachable;
    if (reserved_byte != 0) return error.InvalidReservedByte;

    const address_type_int = reader.takeByte() catch unreachable;
    const address_type = AddressType.from_int(address_type_int) orelse return error.InvalidAddressType;

    switch (address_type) {
        .domain_name => {
            const domain_name_length = reader.takeInt(u8, .native) catch unreachable;
            if (domain_name_length == 0) return error.InvalidDomainNameLength;

            const fqdn: []const u8 = reader.take(domain_name_length) catch return error.NotEnoughBytes;
            if (!is_valid_fully_qualified_domain_name(fqdn)) return error.InvalidDomainName;

            // NOTE: In reality port 0 is both a legitimate source and destination, however, it requires bypassing
            // the linux tcp/ip stack and reimplementing it yourself in userspace using raw(7).
            // Check here for more info: https://www.cyber-threat-intelligence.com/publications/IFIPNetworking-2019-port0.pdf
            // Or here: https://acid.vegas/blog/the-port-that-does-not-exist/
            const port = reader.takeInt(u16, .big) catch return error.NotEnoughBytes;
            if (command != .udp_associate and port == 0) return error.InvalidPort;

            if (reader.bufferedLen() != 0) return error.TooManyBytes;
            return CommandRequest{
                .command = command,
                .destination_address = .{
                    .domain_name = .{
                        .port = port,
                        .fqdn = fqdn,
                    },
                },
            };
        },
        .ipv4 => {
            const ip = reader.takeInt(u32, .big) catch return error.NotEnoughBytes;
            const port = reader.takeInt(u16, .big) catch return error.NotEnoughBytes;
            if (command != .udp_associate and port == 0) return error.InvalidPort;

            if (reader.bufferedLen() != 0) return error.TooManyBytes;
            return CommandRequest{
                .command = command,
                .destination_address = .{
                    .posix_address = PosixAddress{ .in = linux.sockaddr.in{
                        .addr = std.mem.nativeToBig(u32, ip),
                        .port = std.mem.nativeToBig(u16, port),
                    } },
                },
            };
        },
        .ipv6 => {
            const ip: *[16]u8 = reader.takeArray(16) catch return error.NotEnoughBytes;
            const port = reader.takeInt(u16, .big) catch return error.NotEnoughBytes;
            if (command != .udp_associate and port == 0) return error.InvalidPort;

            if (reader.bufferedLen() != 0) return error.TooManyBytes;
            return CommandRequest{
                .command = command,
                .destination_address = .{
                    .posix_address = PosixAddress{ .in6 = linux.sockaddr.in6{
                        .addr = ip.*,
                        .port = std.mem.nativeToBig(u16, port),
                        .flowinfo = 0,
                        .scope_id = 0,
                    } },
                },
            };
        },
    }
}

// VER(1) + METHOD(1).
const auth_method_negotiation_reply_message_size: u8 = 1 + 1;

const unacceptable_auth_method_reply_message: [auth_method_negotiation_reply_message_size]u8 = .{
    constants.socks_version,
    @intFromEnum(AuthMethod.unacceptable),
};

const accepted_tls_method_reply_message: [auth_method_negotiation_reply_message_size]u8 = .{
    constants.socks_version,
    @intFromEnum(AuthMethod.tls),
};

const accepted_none_method_reply_message: [auth_method_negotiation_reply_message_size]u8 = .{
    constants.socks_version,
    @intFromEnum(AuthMethod.none),
};

const accepted_credentials_method_reply_message: [auth_method_negotiation_reply_message_size]u8 = .{
    constants.socks_version,
    @intFromEnum(AuthMethod.credentials),
};

/// VER(1) + NMETHODS(1).
const auth_method_negotiation_request_message_min_size = 1 + 1;

/// NOTE: The real size is actually 1 + 1 + 255 = 257, but we don't tolerate clients sending that many methods, they are clearly malicious.
const auth_method_negotiation_request_message_max_size = std.math.maxInt(u8);

/// The largest command negotiation message is one which contains a domain_name of length 255
/// VER(1) + CMD(1) + RSV(1) + ATYP(1) + DST.ADDR(1 + 255) + DST.PORT(2).
const command_negotiation_request_message_max_size = 1 + 1 + 1 + 1 + (1 + 255) + 2; // 262

/// The smallest command negotiation message that can be parsed but contains invalid data (0 length domain name).
/// VER(1) + CMD(1) + RSV(1) + ATYP(1) + DST.ADDR(1) + DST.PORT(2).
const command_negotiation_request_message_min_size = 1 + 1 + 1 + 1 + (1 + 0) + 2;

const command_negotiation_request_message_ipv4_size = 1 + 1 + 1 + 1 + 4 + 2;
const command_negotiation_request_message_ipv6_size = 1 + 1 + 1 + 1 + 16 + 2;

/// VER(1) + REP(1) + RSV(1) + ATYP(1) + BND.ADDR(4) + BND.PORT(2).
const command_negotiation_failure_reply_message_size = 1 + 1 + 1 + 1 + 4 + 2;

/// VER(1) + REP(1) + RSV(1) + ATYP(1) + BND.ADDR(4) + BND.PORT(2).
const command_negotiation_success_ipv4_reply_message_size = 1 + 1 + 1 + 1 + 4 + 2;

/// VER(1) + REP(1) + RSV(1) + ATYP(1) + BND.ADDR(16) + BND.PORT(2).
const command_negotiation_success_ipv6_reply_message_size = 1 + 1 + 1 + 1 + 16 + 2;

/// This is an invalid reply. The address cannot be a domain name.
const _command_negotiation_success_reply_message_max_size = 1 + 1 + 1 + 1 + (1 + 255) + 2;

/// The command reply on success when dealing with a CONNECT session.
const command_negotiation_success_reply_for_connect = build_command_success_reply(Address{ .ipv4 = 0 }, 0);

/// TODO: Reject any length (ULEN/PLEN) equal to zero..
/// VER(1) + ULEN(1) + UNAME(1) + PLEN(1) + PASSWD(1)
const credentials_sub_negotiation_request_message_min_size = 1 + 1 + 1 + 1 + 1;

/// VER(1) + ULEN(1) + UNAME(255) + PLEN(1) + PASSWD(255) = 513.
const credentials_sub_negotiation_request_message_max_size = 1 + 1 + 255 + 1 + 255;

/// VER(1) + STATUS(1)
const credentials_sub_negotiation_reply_message_size = 1 + 1;

const sub_negotiation_version = 1;

const sub_negotiation_success: u8 = 0;
const sub_negotiation_failure: u8 = 1;

const credentials_sub_negotiation_success_reply_message = [credentials_sub_negotiation_reply_message_size]u8{
    constants.socks_version,
    sub_negotiation_success,
};

const credentials_sub_negotiation_failure_reply_message = [credentials_sub_negotiation_reply_message_size]u8{
    constants.socks_version,
    sub_negotiation_failure,
};

const CredentialsRequest = struct {
    username: []const u8,
    password: []const u8,
};

const CredentialsError = error{
    InvalidUsername,
    InvalidPassword,

    InvalidUsernameLen,
    InvalidPasswordLen,

    InvalidSocksVersion,
    NotEnoughBytes,
    TooManyBytes,
};

pub fn validate_username(username: []const u8) CredentialsError!void {
    // TODO: add more validation logic, like minimum required characters of certain types etc.
    assert(username.len <= std.math.maxInt(u8));
    if (username.len < constants.min_username_length) return error.InvalidUsernameLen;
}

pub fn validate_password(password: []const u8) CredentialsError!void {
    // TODO: add more validation logic, like minimum required characters of certain types etc.
    assert(password.len <= std.math.maxInt(u8));
    if (password.len < constants.min_password_length) return error.InvalidPasswordLen;
}

fn parse_and_validate_credentials_sub_negotiation_request(buffer: []const u8) CredentialsError!CredentialsRequest {
    assert(buffer.len > 0);
    if (buffer.len < credentials_sub_negotiation_request_message_min_size) return error.NotEnoughBytes;
    if (buffer.len > credentials_sub_negotiation_request_message_max_size) return error.TooManyBytes;

    var reader: IO.Reader = .fixed(buffer);
    const socks_version = reader.takeInt(u8, .native) catch return error.NotEnoughBytes;
    if (socks_version != constants.socks_version) return error.InvalidSocksVersion;

    const username_len = reader.takeInt(u8, .native) catch return error.NotEnoughBytes;
    const username: []const u8 = reader.take(username_len) catch return error.NotEnoughBytes;
    try validate_username(username);

    const password_len = reader.takeInt(u8, .native) catch return error.NotEnoughBytes;
    const password: []const u8 = reader.take(password_len) catch return error.NotEnoughBytes;
    try validate_password(password);

    if (reader.bufferedLen() != 0) return error.TooManyBytes;
    return CredentialsRequest{
        .username = username,
        .password = password,
    };
}

const available_auth_methods = [_]AuthMethod{.none};

const available_commands = [_]Command{ .connect, .udp_associate };

const Command = enum(u8) {
    none = 0,
    connect = 1,
    bind = 2,
    udp_associate = 3,

    pub fn from_int(i: u8) ?Command {
        if (i == 0) {
            return null;
        }
        return std.enums.fromInt(Command, i) orelse null;
    }
};

const Reply = enum(u8) {
    success = 0,
    socks_server_failure = 1,
    ruleset_violation = 2,
    network_unreachable = 3,
    host_unreachable = 4,
    connection_refused = 5,
    ttl_expired = 6,
    command_not_supported = 7,
    address_type_not_supported = 8,

    pub fn from_int(i: u8) ?Reply {
        return std.enums.fromInt(Reply, i) orelse null;
    }
};

const AddressType = enum(u3) {
    ipv4 = 1,
    domain_name = 3,
    ipv6 = 4,

    pub fn from_int(i: u8) ?AddressType {
        return std.enums.fromInt(AddressType, i) orelse null;
    }
};

const Address = union(AddressType) {
    ipv4: u32,
    domain_name: []const u8,
    ipv6: u128,
};

pub fn build_commmand_failure_reply(comptime reply: Reply) [command_negotiation_failure_reply_message_size]u8 {
    assert(reply != .success);
    const rsv: u8 = 0;
    const rep: u8 = @intFromEnum(reply);
    const atyp: u8 = @intFromEnum(AddressType.ipv4);
    const bnd_port: [2]u8 = .{ 0, 0 };
    const bnd_addr: [4]u8 = .{ 0, 0, 0, 0 };
    return [_]u8{ constants.socks_version, rep, rsv, atyp } ++ bnd_addr ++ bnd_port;
}

// Only useful to call for a UDP Associate session which has a dynamic port aspect to it which the client needs to be informed of.
// For CONNECT sessions we can send the address and port as zeroes.
// Due to the dynamic nature of the address's value, this must be stored within `buffer_ptr` before being sent out.
pub fn build_command_success_reply(
    comptime addr: Address,
    port: u16,
) switch (addr) {
    .ipv4 => [command_negotiation_success_ipv4_reply_message_size]u8,
    .ipv6 => [command_negotiation_success_ipv6_reply_message_size]u8,
    else => unreachable,
} {
    if (!@inComptime()) {
        assert(port > 0);
    }
    const rsv: u8 = 0;
    const rep: u8 = @intFromEnum(Reply.success);
    const atyp: u8 = @intFromEnum(@as(AddressType, addr));
    return switch (addr) {
        .ipv4 => [_]u8{ constants.socks_version, rep, rsv, atyp } ++ std.mem.toBytes(addr.ipv4) ++ std.mem.toBytes(port),
        .ipv6 => [_]u8{ constants.socks_version, rep, rsv, atyp } ++ std.mem.toBytes(addr.ipv6) ++ std.mem.toBytes(port),
        else => unreachable,
    };
}

pub fn serialize_udp_associate_success_reply(buffer: []u8, bind_address: *const IP_Address, bind_port: u16) usize {
    assert(buffer.len >= command_negotiation_success_ipv6_reply_message_size);

    var posix_address: PosixAddress = undefined;
    _ = address_to_posix(bind_address, &posix_address);

    var w: IO.Writer = .fixed(buffer);
    const reserved_byte: u8 = 0;
    w.writeByte(constants.socks_version) catch unreachable;
    w.writeByte(@intFromEnum(Reply.success)) catch unreachable;
    w.writeByte(reserved_byte) catch unreachable;
    // +----+-----+-------+------+----------+----------+
    // |VER | REP |  RSV  | ATYP | BND.ADDR | BND.PORT |
    // +----+-----+-------+------+----------+----------+
    // | X  |  X  | X'00' |  1   | Variable |    2     |
    // +----+-----+-------+------+----------+----------+
    switch (bind_address.*) {
        .ip4 => {
            // sockaddr_in.addr / sockaddr_in.port are encoded as big endian,
            // we simply use .native to write their bytes to the buffer.
            w.writeByte(@intFromEnum(AddressType.ipv4)) catch unreachable;
            w.writeAll(&std.mem.toBytes(posix_address.in.addr)) catch unreachable;
        },
        .ip6 => {
            w.writeByte(@intFromEnum(AddressType.ipv6)) catch unreachable;
            w.writeAll(&posix_address.in6.addr) catch unreachable;
        },
    }
    w.writeInt(u16, bind_port, .big) catch unreachable;
    return w.end;
}

/// The address and port are expected to be in native byte order.
/// The address may be ipv4 mapped ipv6.
pub fn serialize_udp_message_header(buffer: []u8, address: u128, port: u16) usize {
    assert(buffer.len >= constants.maximum_udp_message_header_size);
    var w: IO.Writer = .fixed(buffer);

    const reserved: u16 = 0;
    const fragment_number: u8 = 0; // Never fragment.
    w.writeInt(u16, reserved, .big) catch unreachable;
    w.writeByte(fragment_number) catch unreachable;

    const is_ipv4_mapped_ipv6_address = net.is_ipv4_mapped(address);
    if (is_ipv4_mapped_ipv6_address) {
        w.writeByte(@intFromEnum(AddressType.ipv4)) catch unreachable;
        w.writeInt(u32, net.unmap_ipv4_mapped_ipv6(address), .big) catch unreachable;
    } else {
        w.writeByte(@intFromEnum(AddressType.ipv6)) catch unreachable;
        w.writeInt(u128, address, .big) catch unreachable;
    }
    w.writeInt(u16, port, .big) catch unreachable;

    const header_size = w.end;
    assert(header_size == constants.minimum_udp_message_header_size or header_size == constants.maximum_udp_message_header_size);
    return header_size;
}

const failure_replies: [9][command_negotiation_failure_reply_message_size]u8 = .{
    undefined, // no build_commmand_failure_reply(.success)
    build_commmand_failure_reply(.socks_server_failure),
    build_commmand_failure_reply(.ruleset_violation),
    build_commmand_failure_reply(.network_unreachable),
    build_commmand_failure_reply(.host_unreachable),
    build_commmand_failure_reply(.connection_refused),
    build_commmand_failure_reply(.ttl_expired),
    build_commmand_failure_reply(.command_not_supported),
    build_commmand_failure_reply(.address_type_not_supported),
};

comptime {
    assert(builtin.os.tag == .linux);

    assert(available_auth_methods.len > 0);
    assert(std.mem.findScalar(AuthMethod, &available_auth_methods, .tls) == null);

    // It makes no sense for the `.unacceptable` method to be in the available_auth_methods.
    assert(std.mem.findScalar(AuthMethod, &available_auth_methods, .gssapi) == null);
    assert(std.mem.findScalar(AuthMethod, &available_auth_methods, .unacceptable) == null);
    assert(std.mem.findScalar(AuthMethod, &available_auth_methods, .novell_directory_services_authentication) == null);
    assert(std.mem.findScalar(AuthMethod, &available_auth_methods, .challenge_response_authentication_method) == null);
    assert(std.mem.findScalar(AuthMethod, &available_auth_methods, .challenge_handshake_authentication_protocol) == null);

    // assert(std.mem.findScalar(AuthMethod, &available_auth_methods, .credentials) != null);

    assert(std.mem.findScalar(Command, &available_commands, .none) == null);
    assert(std.mem.findScalar(Command, &available_commands, .bind) == null); // Won't support the BIND command.
}

const ConnectionPhase = enum {
    auth_method_negotiation,
    auth_sub_negotiation,
    // TODO: check if this one is useful for send misdirection.
    command_negotiation,
    transferring,
};

const Operation = union(enum) {
    create_socket: struct {
        domain: u32,
        socket_type: u32,
        protocol: u32,
    },
    accept: struct {
        socket: linux.fd_t,
        address: PosixAddress,
        address_size: linux.socklen_t,
    },
    read_signalfd: struct {
        fd: linux.fd_t,
        siginfo: linux.signalfd_siginfo, // buffer: []u8,
    },
    read: struct {
        fd: linux.fd_t,
        buffer: []u8,
    },
    recv: struct { // Should not be used for udp. Use recvmsg or recvmmsg.
        socket: linux.fd_t,
        buffer: []u8,
        flags: u32,

        timeout: ?struct {
            ts: linux.kernel_timespec,
            flags: u32,
        } = null,
    },
    send: struct { // Should not be used for udp. Use sendmsg or sendmmsg.
        socket: linux.fd_t,
        buffer: []const u8,
        flags: u32,

        /// NOTE: This **may** be useless.
        timeout: ?struct {
            ts: linux.kernel_timespec,
            flags: u32,
        } = null,
    },
    connect: struct {
        socket: linux.fd_t,
        address: PosixAddress,
        // NOTE: Timeout is non negotiable.
        timeout: struct {
            ts: linux.kernel_timespec,
            flags: u32,
        },
    },
    close: struct { // Only used for sockets.
        fd: linux.fd_t,
    },
    shutdown: struct {
        socket: linux.fd_t,
    },
    recvmsg: struct {
        // We take in a pointer to the socket to be able to compute the pointer of the UdpConnection.
        socket: *linux.fd_t,
        buffer: []u8,
        flags: u32,

        /// We use this to store the address+port that the client will be using
        /// to send us its first udp message. The address must be the same as
        /// the one that it used to connect over tcp, while the port can be different.
        ///
        /// TODO: connect to this address in exactly one handler.
        remote_address: PosixAddress,

        iovec: posix.iovec,
        msghdr: linux.msghdr,
    },
    /// Used on the servers facing dual-stack socket by the client.
    /// Since this socket is bound to a wildcard address, we must specify the source addres per udp message.
    /// If only we could bind to both an ipv4 and ipv6!
    sendmsg_with_src: struct {
        const cmsg_pktinfo_buffer_size = net.cmsg.space(@sizeOf(linux.in6_pktinfo));

        flags: u32,
        socket: *linux.fd_t,

        cmsg_buffer: [cmsg_pktinfo_buffer_size]u8 align(net.cmsg_align),

        iovec: posix.iovec_const,
        msghdr: linux.msghdr_const,

        source_address: PosixAddress,
        destination_address: PosixAddress,
    },
    /// Used on the client facing udp socket by the servers.
    /// The 2 iovecs are used due to the udp_associate header
    /// which must be computed after receiving a server's message.
    sendmsg: struct {
        socket: *linux.fd_t,
        flags: u32,
        destination_address: PosixAddress,
        msghdr: linux.msghdr_const, // Contains the buffers_count with invariant (buffers_count > 0 and buffers_count <= sendmsg.iov.len)
        iov: [2]posix.iovec,
    },
    cancel_all_requests: void,
    /// Its sole purpose is to coordinate safe session teardown and requests cancelation during proxy shutdown.
    /// TODO: change name to something more appropriate like final_op.
    /// TODO: Review whether prep_cancel(&peer.inflight_operation) can be used for connect_session shutdown.
    nop: void,
    log_state: struct {
        ts: linux.kernel_timespec,
    },
    cancel_fd: struct {
        fd: linux.fd_t,
        flags: u32,
    },
};

/// NOTE: The connection is responsible for setting its own state.
/// So the handler for any given connection is prohibited from setting the state of any other connection.
const ConnectionState = union(enum) {
    /// This holds the amount of bytes in the auth negotiation phase (stored in Connection.buffer).
    /// NOTE: The RFC states that the client's negotiation can be up to 257 bytes.
    /// In practice this is too much and 255 bytes are more than enough to represent the entire negotiation.
    /// Even a u8 is too much for a client to use entirely. The RFC's largess should be ignored.
    /// Any client sending a request of 256 bytes or more will be disconnected + banned for malicious activity.
    ///
    /// Dual use state:
    /// 1) When receiving data, it tracks how many bytes are in the auth method message sent by the client.
    /// 2) When sending data, it tracks how many bytes have been copied to the kernel for the reply.
    ///
    /// NOTE: For the second case, it's only useful to track the copied bytes in case of a tcp partial write.
    /// This is extremly unlikely to happen for a small amount of bytes, but you can never been too careful with this.
    auth_method_negotiation: u8,

    /// For credentials negotiation.
    auth_sub_negotiation: u10,

    /// Holds the amount of bytes in the command negotiation phase.
    ///
    /// It also has a dual use:
    /// 1) When receiving the command request bytes
    /// 2) When sending the command request bytes
    command_negotiation: u9,

    /// TODO: Figure out if connection_to_server should be its own state
    /// or if it should simply stay as part of the command negotiation.
    transferring,

    /// Used when an error occurs in the middle of the command negotiation phase.
    terminating_with_reply: Reply,

    /// Used when an error or disconnection occurs during the auth negotiation / command negotiation / transferring phase.
    terminating: ConnectionPhase,

    /// Used for coordinating shutdown for Connection which exist in an established session.
    terminated,
};

const Connection = struct {
    kind: enum(u2) {
        /// For the control plane in UDP associate and data plane in CONNECT.
        client_tcp,

        server_tcp,

        client_udp,

        server_udp,
    },

    /// Relevant for encapsulation for when the server sends us data.
    /// Relevant for decapsulation for when the client sends us data.
    negotiated_auth_method: AuthMethod,

    /// TODO: Get rid of this ? The Session struct is already tagged.
    negotiated_command: Command,

    socket: linux.fd_t,

    /// When querying for the ipv4 mapping of a domain name the first 4kb
    /// will used to hold the UDP reply from the resolver.
    buffer_ptr: *[constants.total_buffer_size]u8,

    /// NOTE: Realtime clock is unreliable, and monotonic can still go backwards.
    ///
    /// Stores the amount of nanoseconds since system startup.
    established_at_ns: u64,

    traffic_stats: struct {
        bytes_in: u64 = 0,
        bytes_out: u64 = 0,
    } = .{},

    session_id: SessionId,

    state: ConnectionState,

    /// Check remote_address.any.family for address type.
    remote_address: PosixAddress,

    /// We are either receiving data from a Connection or sending the data we received from it to its peer but not both at the same time.
    /// These operations must be tied to each other for back pressure, bounded memory usage and just overall easier cleanup of inflight SQEs.
    /// TODO: document all the ways this operation gets used.
    inflight_operation: Operation,

    pub fn remote_ip_address(connection: *const Connection) u128 {
        // TODO: verify whether this is has any endianess issues....
        return switch (connection.remote_address.any.family) {
            linux.AF.INET => connection.remote_address.in.addr,
            linux.AF.INET6 => std.mem.bytesToValue(u128, &connection.remote_address.in6.addr),
            else => unreachable,
        };
    }

    pub fn port(connection: *const Connection) u16 {
        return switch (connection.remote_address.any.family) {
            linux.AF.INET => std.mem.bigToNative(u16, connection.remote_address.in.port),
            linux.AF.INET6 => std.mem.bigToNative(u16, connection.remote_address.in6.port),
            else => unreachable,
        };
    }

    pub fn socket_type(self: *const Connection) enum { tcp, udp } {
        return switch (self.kind) {
            .client_udp, .server_udp => .udp,
            .client_tcp, .server_tcp => .tcp,
        };
    }
};

const SessionId = u128;

const UdpConnection = struct {
    /// Although this field is named "kind". It is also used to signal the terminating state.
    kind: union(enum(u2)) {
        /// We expect the client to use the same ip address that it used for making
        /// the tcp connection to the proxy. So we only store the remote_port.
        /// Source port 0 is valid in the UDP path.
        client: u16,

        servers: u16,

        terminating_client,
        terminating_servers,
    },

    socket: linux.fd_t,
    remote_address: ?PosixAddress,

    /// Used to coordinate shutdown.
    /// Invariant: inflight_operations_ref_count <= max_udp_destinations.
    inflight_operations_ref_count: u16 = 0,

    buffer_ptr: *[constants.total_buffer_size]u8,

    traffic_stats: struct {
        bytes_in: u64 = 0,
        bytes_out: u64 = 0,
    },

    session_id: SessionId,

    // Invariant: inflight_operations.len == max_udp_destinations
    inflight_operations: []Operation,
};

const UdpMessageError = error{
    InvalidReservedBytes,
    InvalidAddressType,
    InvalidAddressFormat,
    InvalidDomainName,
    InvalidPort,
    NotEnoughBytes,
};

const UdpMessage = struct {
    /// NOTE: Both the port and the address are stored
    /// in native byte order. So they must be converted
    /// to network byte order when used in PosixAddress.
    port: u16,
    address: union(enum(u1)) {
        ipv4: u32,
        ipv6: u128,
    },
    data: []u8,

    pub fn destination_address(udp_message: *const UdpMessage) PosixAddress {
        switch (udp_message.address) {
            .ipv4 => {
                return PosixAddress{ .in = .{
                    .port = std.mem.nativeToBig(u16, udp_message.port),
                    .addr = std.mem.nativeToBig(u32, udp_message.address.ipv4),
                }, };
            },
            .ipv6 => {
                return PosixAddress{ .in6 = .{
                    .flowinfo = 0,
                    .scope_id = 0,
                    .port = std.mem.nativeToBig(u16, udp_message.port),
                    .addr = std.mem.toBytes(std.mem.nativeToBig(u128, udp_message.address.ipv6)),
                } };
            },
        }
    }

    pub fn init(buffer: []const u8) UdpMessageError!UdpMessage {
        if (buffer.len < constants.minimum_udp_message_header_size) return error.NotEnoughBytes;
        var reader: IO.Reader = .fixed(buffer);
        const reserved = reader.takeInt(u16, .native) catch unreachable;
        _ = reserved;

        const fragment_number = reader.takeByte() catch unreachable;
        _ = fragment_number; // Fragmentation is not implemented.

        const address_type_int = reader.takeByte() catch unreachable;
        const address_type = AddressType.from_int(address_type_int) orelse return error.InvalidAddressType;

        const address: union(enum(u1)) { ipv4: u32, ipv6: u128 } =
            switch (address_type) {
                .ipv4 => .{ .ipv4 = reader.takeInt(u32, .big) catch return error.NotEnoughBytes },
                .ipv6 => .{ .ipv6 = reader.takeInt(u128, .big) catch return error.NotEnoughBytes },
                .domain_name => return error.InvalidAddressType,
            };

        // Prevent these from being used since we rely on them for
        // mapping purposes when converting from ipv4 to ipv6.
        // TODO: Move this to the proxy to filter forbidden destinations.
        if (address == .ipv6) {
            if (net.is_ipv4_mapped(address.ipv6) or net.is_ipv4_compatible(address.ipv6))
                return error.InvalidAddressFormat;
        }

        const port = reader.takeInt(u16, .big) catch return error.NotEnoughBytes;
        if (port == 0) return error.InvalidPort;

        const data = reader.buffered();
        maybe(data.len == 0);

        return UdpMessage{
            .port = port,
            .address = switch (address) {
                .ipv4 => |addr| .{ .ipv4 = addr },
                .ipv6 => |addr| .{ .ipv6 = addr },
            },
            .data = data,
        };
    }
};

/// * client_udp_socket: IPv4 only traffic, which gets sent to either IPv4 or IPv6 remotes.
/// * servers_udp_socket: should be able to send/recv both IPv4 and IPv6 traffic.
///
/// * client_udp_socket will be bound to the IPv4 Address.
/// * NOTE: *_bind_port will be in native endian byte order.
const UdpAssociateSockets = struct {
    client_udp_socket_bind_port: u16,
    servers_udp_socket_bind_port: u16,

    client_udp_socket: linux.fd_t,
    servers_udp_socket: linux.fd_t,
};

const wildcard_address = IP_Address.parse("::", 0) catch unreachable;

fn create_sockets_for_udp_associate(proxy_ip_address: *const IP_Address) OsError!UdpAssociateSockets {
    // NOTE: We must later connect(2) this socket to set the remote's address (we don't know the client's port yet).
    // We do this later since we assume the client is behind a NAT (even if it isn't)
    // and we don't trust its supplied ip/port in the request to be the one it'll use.
    // Even the port number can be NATd. So clients must send this ip/port combination set to all zeroes.
    const client_udp_socket: linux.fd_t = try switch (proxy_ip_address.*) {
        .ip4 => net.create_socket(.ipv4, .udp),
        .ip6 => net.create_socket(.ipv6, .udp),
    };
    errdefer net.close_socket(client_udp_socket);

    var bind_address: IP_Address = proxy_ip_address.*;
    bind_address.setPort(0);
    try net.bind_socket(client_udp_socket, &bind_address);

    // NOTE: bind(2) on linux does not allow for port 0 to be bound to.
    // If no port other than 0 is available, then bind_socket above would've failed.
    const client_udp_socket_bind_port: u16 = try net.get_socket_port(client_udp_socket);
    assert(client_udp_socket_bind_port != 0);

    // NOTE: We allow the client to target both ipv4 and ipv6 remotes.
    // So we make the servers' socket dual-stack. However, this socket
    // can't be bound to an ipv6 address as doing so prevents sending ipv4 traffic.
    //
    // NOTE: Make sure net.ipv6.bindv6only is set to false.
    const servers_udp_socket = try net.create_socket(.ipv6, .udp);
    errdefer net.close_socket(servers_udp_socket);

    const restrict_traffic_to_ipv6: c_int = @intFromBool(false);
    try net.setsockopt(servers_udp_socket, linux.IPPROTO.IPV6, linux.IPV6.V6ONLY, &std.mem.toBytes(restrict_traffic_to_ipv6));

    try net.bind_socket(servers_udp_socket, &wildcard_address);
    const servers_udp_socket_bind_port: u16 = try net.get_socket_port(servers_udp_socket);
    assert(servers_udp_socket_bind_port != 0);

    return UdpAssociateSockets{
        .client_udp_socket = client_udp_socket,
        .servers_udp_socket = servers_udp_socket,
        .client_udp_socket_bind_port = client_udp_socket_bind_port,
        .servers_udp_socket_bind_port = servers_udp_socket_bind_port,
    };
}

const ServerActivity = struct {
    port: u16,
    timestamp_ns: u64,
    // Stored in native byte order.
    address: u128,
};

const Session = union(enum(u1)) {
    connect: struct {
        client_tcp_data_plane: Connection,
        server_tcp_data_plane: Connection,
    },
    udp_associate: struct {
        const Self = @This();

        client_tcp_control_plane: Connection,

        client_udp_data_plane: UdpConnection,
        servers_udp_data_plane: UdpConnection,

        /// Stores the ipv4 mapped ipv6 addresses of the servers (including port numbers) alongside the last activity timestamp.
        ///
        /// When a message comes in from the client we attempt to append to the list and if this fails,
        /// look for the least active address+port combination to kick from the list and replace with the new address.
        ///
        /// When a message comes in from a server, we make sure that it's coming from one which exists in this ArrayList
        /// and update its last activity accordingly, if it doesn't exist then it's safe to drop the message.
        ///
        /// The cache is never flushed once it is full, only individual elements are replaced with newer ones.
        ///
        /// We can tell whether the client has made its first request by checking that the length of the cache is greater than 0.
        ///
        /// TLDR: an LRU cache.
        ///
        /// NOTE: I plan on having only a handful of destinations, so the usage of an ArrayList should be enough.
        ///
        /// Invariant: servers_activity.len <= max_udp_destinations.
        servers_activity: std.ArrayListUnmanaged(ServerActivity),

        /// Attempts to update the server's activity if it already exists, else adds it.
        ///
        /// Must be used when receiving data from client.
        ///
        /// Returns true if server was updated.
        pub fn update_or_add_server_activity(self: *Self, most_recent_server_activity: *const ServerActivity) bool {
            const was_updated = self.update_server_activity(most_recent_server_activity);
            if (was_updated) {
                return true;
            }
            self.servers_activity.appendBounded(most_recent_server_activity.*) catch {
                self.find_least_active_server().* = most_recent_server_activity.*;
            };
            return false;
        }

        /// Must be used when receiving data from the server.
        ///
        /// Returns true if the destination server was updated.
        pub fn update_server_activity(self: *Self, most_recent_server_activity: *const ServerActivity) bool {
            if (self.find_server_activity_for_destination(most_recent_server_activity)) |server_activity| {
                assert(server_activity.timestamp_ns <= most_recent_server_activity.timestamp_ns);
                server_activity.* = most_recent_server_activity.*;
                return true;
            }
            return false;
        }

        /// Returns a pointer to a server activity within the ArrayList if both the activity.address and activity.port match else null.
        pub fn find_server_activity_for_destination(self: *Self, activity: *const ServerActivity) ?*ServerActivity {
            for (self.servers_activity.items) |*server_activity| {
                const is_same_server = server_activity.address == activity.address and server_activity.port == activity.port;
                if (is_same_server) {
                    return server_activity;
                }
            }
            return null;
        }

        /// Finds the least active server by timestamp and returns a pointer to it.
        ///
        /// Expects the servers_activity to be non empty.
        pub fn find_least_active_server(self: *Self) *ServerActivity {
            var least_active_server: *ServerActivity = &self.servers_activity.items[0];
            for (self.servers_activity.items[1..]) |*server_activity| {
                if (server_activity.timestamp_ns < least_active_server.timestamp_ns)
                    least_active_server = server_activity;
            }
            return least_active_server;
        }
    },

    pub fn id(self: *const Session) SessionId {
        switch (self.*) {
            .connect => |*connect_session| {
                assert(connect_session.client_tcp_data_plane.session_id == connect_session.server_tcp_data_plane.session_id);
                return connect_session.client_tcp_data_plane.session_id;
            },
            .udp_associate => |*udp_associate_session| {
                assert(udp_associate_session.servers_udp_data_plane.session_id == udp_associate_session.client_udp_data_plane.session_id);
                assert(udp_associate_session.servers_udp_data_plane.session_id == udp_associate_session.client_tcp_control_plane.session_id);
                return udp_associate_session.servers_udp_data_plane.session_id;
            },
        }
    }

    pub fn assert_invariants(session: *const Session) void {
        switch (session.*) {
            .connect => |*connect_session| {
                const client_connection = &connect_session.client_tcp_data_plane;
                const server_connection = &connect_session.server_tcp_data_plane;
                assert(client_connection.socket != server_connection.socket);
                assert(client_connection.socket > 2);
                assert(server_connection.socket > 2);
                assert(client_connection.session_id == server_connection.session_id);

                assert(client_connection.kind == .client_tcp);
                assert(server_connection.kind == .server_tcp);

                // TODO: Try to get rid of these.
                assert(client_connection.negotiated_command != .connect);
                assert(server_connection.negotiated_command != .connect);

                assert(client_connection.state == .command_negotiation or
                    client_connection.state == .transferring or
                    client_connection.state == .terminated or
                    (client_connection.state == .terminating and client_connection.state.terminating == .transferring));

                assert(server_connection.state == .transferring or
                    server_connection.state == .terminated or
                    (server_connection.state == .terminating and server_connection.state.terminating == .transferring));
            },
            .udp_associate => |*udp_associate_session| {
                const client_tcp_connection: *const Connection = &udp_associate_session.client_tcp_control_plane;
                const client_udp_connection: *const UdpConnection = &udp_associate_session.client_udp_data_plane;
                const servers_udp_connection: *const UdpConnection = &udp_associate_session.servers_udp_data_plane;

                assert(client_tcp_connection.session_id == client_udp_connection.session_id);
                assert(client_tcp_connection.session_id == servers_udp_connection.session_id);

                assert(client_tcp_connection.socket > 2);
                assert(client_udp_connection.socket > 2);
                assert(servers_udp_connection.socket > 2);

                assert(client_tcp_connection.socket != client_udp_connection.socket);
                assert(client_tcp_connection.socket != servers_udp_connection.socket);
                assert(client_udp_connection.socket != servers_udp_connection.socket);

                assert(client_udp_connection.inflight_operations_ref_count <= client_udp_connection.inflight_operations.len);
                assert(servers_udp_connection.inflight_operations_ref_count <= servers_udp_connection.inflight_operations.len);
            },
        }
    }
};

const ProxyStats = struct {
    abrupt_connection_terminations_count: u64 = 0,
    graceful_connection_terminations_count: u64 = 0,

    median_connection_duration_ms: u64 = 0,
    average_connection_duration_ms: u64 = 0,
    maximum_connection_duration_ms: u64 = 0,

    commands_count: struct {
        bind_command_count: u64 = 0,
        connect_command_count: u64 = 0,
        udp_associate_command_count: u64 = 0,
    } = .{},

    // Keeps track of how many times each method was picked.
    authentication_methods_count: struct {
        no_auth_count: u64 = 0,
        gssapi_count: u64 = 0,
        credentials_count: u64 = 0,
        challenge_response_authentication_method_count: u64 = 0,
        challenge_handshake_authentication_protocol_count: u64 = 0,
        tls_count: u64 = 0,
        novell_directory_services_authentication_count: u64 = 0,
        unacceptable_count: u64 = 0,
    } = .{},

    peak_connections_count: u64 = 0,

    total_connections_accepted: u64 = 0,

    total_bytes_in: u64 = 0,
    total_bytes_out: u64 = 0,

    total_sqes_submitted: u64 = 0,
};

const ProxyConfig = struct {
    io_ring_size: u16 = 256,

    max_clients_count: u16 = 32,

    /// This determines how many remote udp destinations we keep track of.
    /// Newer udp destinations will evict the oldest un-used ones and take their place.
    max_udp_destinations: u8 = 32,

    // NOTE: read the NOTES part of listen(2) before modifying this.
    listen_backlog: u32 = 64,

    defer_accept_timeout_sec: c_int = 10,

    /// TODO: add support for multiple addresses and custom ports.
    /// TODO: Add flag to pick whether to bind to ipv4 or ipv6.
    /// NOTE: We bind to an ipv4 address for listening to incoming client
    /// connections, and we use both the same ipv4 address, and another
    /// ipv6 address to communicate to servers.
    ipv4_address: IO.net.Ip4Address,
    ipv6_address: IO.net.Ip6Address,

    /// TODO: Deal with SSRF(https://en.wikipedia.org/wiki/Server-side_request_forgery).
    forbidden_dst_ports: []u16,
    forbidden_dst_ipv4_addresses: []u32,
    forbidden_dst_ipv6_addresses: []u128,
    forbidden_dst_domain_names: [][]const u8,

    pub fn init(config: struct {
        io_ring_size: ?u16,
        max_clients_count: ?u16,
        max_udp_destinations: ?u8,
        listen_backlog: ?u32,
        defer_accept_timeout_sec: ?c_int,

        ipv4_address: IO.net.Ip4Address,
        ipv6_address: IO.net.Ip6Address,

        forbidden_dst_ports: []u16,
        forbidden_dst_ipv4_addresses: []u32,
        forbidden_dst_ipv6_addresses: []u128,
        forbidden_dst_domain_names: [][]const u8,
    }) !ProxyConfig {
        var proxy_config: ProxyConfig = .{
            .ipv4_address = config.ipv4_address,
            .ipv6_address = config.ipv6_address,
            .forbidden_dst_ports = config.forbidden_dst_ports,
            .forbidden_dst_ipv4_addresses = config.forbidden_dst_ipv4_addresses,
            .forbidden_dst_ipv6_addresses = config.forbidden_dst_ipv6_addresses,
            .forbidden_dst_domain_names = config.forbidden_dst_domain_names,
        };
        if (config.io_ring_size) |value| {
            if (value == 0) return error.ZeroRingSize;
            if (value % 2 != 0) return error.OddRingSize;
            proxy_config.io_ring_size = value;
        }
        if (config.max_clients_count) |value| {
            if (value == 0) return error.ZeroMaxClientsCount;
            proxy_config.max_clients_count = value;
        }
        if (config.max_udp_destinations) |value| {
            if (value == 0) return error.ZeroMaxUdpDestinations;
            proxy_config.max_udp_destinations = value;
        }
        if (config.listen_backlog) |value| {
            // NOTE: 0 listen backlog is a valid value (read the code for: sk_acceptq_is_full(const struct sock *sk) in the kernel).
            proxy_config.listen_backlog = value;
        }
        if (config.defer_accept_timeout_sec) |value| {
            if (value == 0) return error.ZeroDeferAcceptTimeoutSeconds;
            if (value < 0) return error.NegativeDeferAcceptTimeoutSeconds;
            proxy_config.defer_accept_timeout_sec = value;
        }
        return proxy_config;
    }
};

const Socks5Proxy = struct {
    io_ring: IO_Uring,
    server_socket: linux.fd_t,
    time: utils.Time,
    stats: ProxyStats,
    config: ProxyConfig,
    buffer_pool: BufferPool(constants.total_buffer_size),

    servers_activity_pool: ChunkPool(ServerActivity),
    inflight_operations_pool: ChunkPool(Operation),

    /// NOTE: This field is also used for closing connections when the proxy is at capacity.
    /// After receiving the close CQE, we reissue another accept SQE using this field.
    accept_operation: Operation,

    read_signalfd_operation: Operation,

    proxy_termination_operation: Operation,

    log_state_operation: Operation,

    log_state_interval_sec: i64,
    /// Used for linking the client and server(s) and helps with clean up.
    session_id: SessionId,

    /// Contains sessions which finished negotiating and in which a bidirectional connection has been established.
    /// We mostly use this due to the UDP associate command.
    /// TODO: Explain why (UDP Associate requires dynamic connections).
    active_sessions: std.AutoHashMapUnmanaged(SessionId, Session),

    /// Contains clients currently in negotiation phase, i.e those which have yet to chose the desired command.
    pending_clients: std.AutoHashMapUnmanaged(linux.fd_t, Connection),

    pub fn init(proxy_config: ProxyConfig, allocator: Allocator) !Socks5Proxy {
        const ring_flags: u32 =
            linux.IORING_SETUP_SUBMIT_ALL |
            linux.IORING_SETUP_COOP_TASKRUN |
            linux.IORING_SETUP_SINGLE_ISSUER |
            linux.IORING_SETUP_DEFER_TASKRUN;

        var io_ring = try IO_Uring.init(proxy_config.io_ring_size, ring_flags);
        errdefer io_ring.deinit();
        assert(io_ring.fd > 2);

        const io_ring_supports_no_drop: bool = (io_ring.features & linux.IORING_FEAT_NODROP) != 0;
        if (!io_ring_supports_no_drop) {
            @panic("nodrop support is required in io_uring: use kernel version >= 5.19");
        }

        // The amount of inflight negotiations can at most be equal to max_clients_count.
        // Once a client has been accepted, we must check that the sum of clients
        // in negotiation phase and active sessions is less than `max_clients_count`.
        assert(proxy_config.max_clients_count > 0);

        assert(proxy_config.max_udp_destinations > 0);
        assert(proxy_config.max_udp_destinations % 2 == 0);

        var pending_clients: std.AutoHashMapUnmanaged(linux.fd_t, Connection) = .empty;
        try pending_clients.ensureTotalCapacity(allocator, proxy_config.max_clients_count);
        errdefer pending_clients.deinit(allocator);

        var active_sessions: std.AutoHashMapUnmanaged(SessionId, Session) = .empty;
        try active_sessions.ensureTotalCapacity(allocator, proxy_config.max_clients_count);
        errdefer active_sessions.deinit(allocator);

        const server_socket = try io_utils.setup_server_socket(
            IP_Address{ .ip4 = proxy_config.ipv4_address },
            proxy_config.listen_backlog,
            proxy_config.defer_accept_timeout_sec,
        );
        errdefer net.close_socket(server_socket);
        assert(server_socket > 2);

        const signalfd = try utils.setup_signalfd(&[_]linux.SIG{
            linux.SIG.HUP, // 1: for configuration reloading
            linux.SIG.INT, // 2: graceful shutdown
            linux.SIG.TERM, // 15: graceful shutdown
        });
        errdefer net.close_socket(signalfd);
        assert(signalfd > 2);

        const buffers_count = utils.total_buffers_count(proxy_config.max_clients_count);
        var buffer_pool: BufferPool(constants.total_buffer_size) = try .init(allocator, buffers_count);
        errdefer buffer_pool.deinit(allocator);

        const max_inflight_operations = utils.max_inflight_operations(proxy_config.max_clients_count, proxy_config.max_udp_destinations);
        assert(max_inflight_operations % proxy_config.max_udp_destinations == 0);

        // One chunk of length max_udp_destinations per udp connection.
        const operation_chunks_count: u32 = max_inflight_operations / proxy_config.max_udp_destinations;
        const operation_chunk_length: u8 = proxy_config.max_udp_destinations;

        var inflight_operations_pool = try ChunkPool(Operation).init(allocator, operation_chunks_count, operation_chunk_length);
        errdefer inflight_operations_pool.deinit(allocator);

        // There are as many chunks as there are UDP sessions (or max_clients_count).
        const activity_chunks_count: u32 = proxy_config.max_clients_count;
        // Each chunk must hold as many as max_udp_destination addresses.
        const activity_chunk_length: u8 = proxy_config.max_udp_destinations;

        var servers_activity_pool = try ChunkPool(ServerActivity).init(allocator, activity_chunks_count, activity_chunk_length);
        errdefer servers_activity_pool.deinit(allocator);

        const read_signalfd_operation = Operation{
            .read_signalfd = .{
                .fd = signalfd,
                .siginfo = std.mem.zeroInit(linux.signalfd_siginfo, .{}),
            },
        };

        // TODO: Pass this as argument to this function.
        // NOTE: Only available for Debug mode.
        const log_state_interval_sec: i64 = 5;
        const log_state_operation = Operation{ .log_state = undefined };

        const proxy_termination_operation = Operation{ .nop = {} };
        const proxy = Socks5Proxy{
            .config = proxy_config,

            .server_socket = server_socket,
            .io_ring = io_ring,

            .time = .{},
            .stats = .{},

            .session_id = 0,
            .buffer_pool = buffer_pool,
            .servers_activity_pool = servers_activity_pool,
            .inflight_operations_pool = inflight_operations_pool,
            .active_sessions = active_sessions,
            .pending_clients = pending_clients,

            .log_state_interval_sec = log_state_interval_sec,
            .log_state_operation = log_state_operation,

            .accept_operation = undefined,
            .read_signalfd_operation = read_signalfd_operation,
            .proxy_termination_operation = proxy_termination_operation,
        };
        return proxy;
    }

    pub fn main_loop(self: *Socks5Proxy) !void {
        self.enqueue_read_signalfd();
        self.enqueue_accept_clients();
        self.enqueue_log_proxy_state();
        _ = self.submit_all_no_wait() catch unreachable;

        std.log.info("proxy started: realtime={d}, monotonic_time={d}.", .{
            self.time.get_realtime(),
            self.time.monotonic_clock(),
        });
        defer std.log.info("proxy exiting: realtime={d}, monotonic_time={d}.", .{
            self.time.get_realtime(),
            self.time.monotonic_clock(),
        });

        while (true) {
            const result: anyerror!bool = self.handle_cqes();
            if (result) |should_continue| {
                // We submit the SQEs even if should_shutdown == true.
                // They get canceled in any case at the end of the while loop.
                _ = self.submit_all_no_wait() catch unreachable;
                if (should_continue) continue;
            } else |err| {
                switch (err) {
                    else => std.log.err("handle_cqes failure reason: {any}. exiting the proxy.", .{err}),
                    error.SignalInterrupt => continue,
                }
            }
            // NOTE: A socks5 proxy has no insight into the bytes it transports (more or less).
            // Graceful termination is therefore impossible. Thus, we take the easy the path here,
            // simply canceling all requests, and exiting the app, the kernel will take care of the sockets tear down.
            // The requests cancelation may interrupt inflight sessions teardown. This is fine.
            self.enqueue_cancel_all_requests();
            _ = self.submit_all_no_wait() catch unreachable;
            break;
        }
    }

    pub fn handle_cqes(self: *Socks5Proxy) anyerror!bool {
        var cqes: [256]linux.io_uring_cqe = undefined;
        const completions_count = try self.io_ring.copy_cqes(&cqes, 1);
        assert(completions_count > 0);

        var should_continue = true;
        for (cqes[0..completions_count]) |*completion| {
            const operation: *Operation = @ptrFromInt(completion.user_data);
            switch (operation.*) {
                .send => self.handle_send(completion),
                .recv => self.handle_recv(completion),
                .close => self.handle_close(completion),
                .accept => self.handle_accept(completion),
                .recvmsg => self.handle_recvmsg(completion),
                .sendmsg => self.handle_sendmsg(completion),
                .sendmsg_with_src => self.handle_sendmsg_with_src(completion),
                .shutdown => self.handle_shutdown(completion),
                .read_signalfd => {
                    if (self.handle_read_signalfd(completion)) {
                        should_continue = false;
                        break; // We drop the next CQEs.
                    }
                },
                .connect => self.handle_connect(completion),
                .create_socket => self.handle_create_socket(completion),
                .log_state => self.handle_log_state(completion),
                .cancel_fd => self.handle_cancel_fd(completion),
                .cancel_all_requests => unreachable,
                else => unreachable,
            }
        }
        return should_continue;
    }

    pub fn handle_create_socket(self: *Socks5Proxy, completion: *const linux.io_uring_cqe) void {
        const operation: *Operation = @ptrFromInt(completion.user_data);
        assert(operation.* == .create_socket);

        const connection: *Connection = @alignCast(@fieldParentPtr("inflight_operation", operation));

        // For UDP associate, we create the 2 sockets synchronously.
        assert(connection.negotiated_command == .connect);

        const result: OsError!linux.fd_t = if (completion.res < 0)
            io_utils.io_uring_error(completion.res)
        else
            @intCast(completion.res);

        // TODO: Add this XOR assertion everywhere that is appropriate.
        const is_pending_client = self.pending_clients.contains(connection.socket);
        const is_active_session = self.active_sessions.contains(connection.session_id);
        assert(is_active_session != is_pending_client);

        if (result) |server_socket| {
            assert(server_socket > 2);

            // Unlike the UDP_Associate, the CONNECT method requires a single create_socket + connect.
            // And this may only happen before session establishement (client still in pending).
            assert(is_pending_client);
            assert(connection.kind == .client_tcp);
            assert(connection.state == .command_negotiation);
            assert(connection.state.command_negotiation > 0);

            const command_request =
                parse_command_negotiation_request(connection.buffer_ptr[0..connection.state.command_negotiation]) catch unreachable;

            // NOTE: DNS resolution should've been performed by now.
            assert(command_request.destination_address != .domain_name);

            // Before connecting to the server, we must make sure to bind the local
            // address to a valid ipv4 / ipv6 rather than allow the kernel to pick one at random.
            var bind_address: IP_Address = switch (command_request.ip_address_type()) {
                .ipv4 => IP_Address{ .ip4 = self.config.ipv4_address },
                .ipv6 => IP_Address{ .ip6 = self.config.ipv6_address },
            };
            bind_address.setPort(0);
            net.bind_socket(server_socket, &bind_address) catch |err| {
                switch (err) {
                    error.BADF, error.LOOP, error.FAULT, error.INVAL, error.NOENT, error.NOTSOCK => unreachable,
                    error.NAMETOOLONG, error.NOTDIR, error.ROFS, error.ISCONN, error.IO => unreachable,

                    // This can either happen due to usage of a port <1024, or
                    // when using domain sockets, we do neither of these.
                    // TODO: See if it's possible for the kernel to pick an ephemeral
                    // port <1024 and end up returning this error if it checks perms?
                    error.ACCES => unreachable,

                    error.NOMEM => std.log.debug("client(ip={d}, port={d}): bind_socket: failed due to low memory.", .{
                        connection.remote_ip_address(), connection.port(),
                    }),
                    error.ADDRINUSE => std.log.debug("client(ip={d}, port={d}): bind_socket: address already in use.", .{
                        connection.remote_ip_address(), connection.port(),
                    }),
                    error.ADDRNOTAVAIL => std.log.debug("client(ip={d}, port={d}): bind_socket: requested nonexistent interface or the address was not local.", .{
                        connection.remote_ip_address(), connection.port(),
                    }),
                    else => std.log.warn("client(ip={d}, port={d}): bind_socket: unknown error {any}", .{
                        connection.remote_ip_address(), connection.port(), err,
                    }),
                }
                // NOTE: I should've never done it this way. I should've closed the server_socket
                // asynchronously and then sent a reply to the client. Stupid hack.
                self.enqueue_connection_reply_for_termination(connection, .socks_server_failure);
                connection.socket = server_socket;
                return;
            };

            const connect_deadline_ns: u64 = connection.established_at_ns + (constants.max_connect_deadline_sec * std.time.ns_per_s);
            self.enqueue_connect(
                &connection.inflight_operation,
                server_socket,
                command_request.destination_address.posix_address,
                .{
                    .ts = .{
                        .sec = @intCast(connect_deadline_ns / std.time.ns_per_s),
                        .nsec = @intCast(connect_deadline_ns % std.time.ns_per_s),
                    },
                    .flags = linux.IORING_TIMEOUT_ABS | linux.IORING_TIMEOUT_BOOTTIME,
                },
            );
            connection.state = .{ .command_negotiation = 0 };
        } else |err| {
            switch (connection.negotiated_command) {
                .connect => {
                    assert(is_pending_client);
                    assert(connection.kind == .client_tcp);
                    assert(connection.state == .command_negotiation);
                    assert(connection.state.command_negotiation > 0);
                    switch (err) {
                        error.AFNOSUPPORT, error.PROTONOSUPPORT => unreachable,
                        error.PROTOTYPE, error.ACCES, error.INVAL => unreachable,
                        else => {
                            std.log.debug("client(ip={d}, port={d}): failed creating the socket {any}.", .{
                                connection.remote_ip_address(),
                                connection.port(),
                                err,
                            });
                            self.enqueue_connection_reply_for_termination(connection, .socks_server_failure);
                        },
                    }
                },
                .udp_associate => unreachable, // All udp sockets are created synchronously.
                else => unreachable,
            }
        }
    }

    pub fn handle_shutdown(self: *Socks5Proxy, completion: *const linux.io_uring_cqe) void {
        const operation: *Operation = @ptrFromInt(completion.user_data);
        assert(operation.* == .shutdown);
        assert(operation.shutdown.socket > 2);
        assert(completion.res <= 0);

        const connection: *Connection = @alignCast(@fieldParentPtr("inflight_operation", operation));
        assert(!self.pending_clients.contains(connection.socket));

        const result: ?OsError = if (completion.res == 0) null else io_utils.io_uring_error(completion.res);
        if (result) |err| {
            switch (err) {
                error.NOBUFS => {
                    // This is trouble if it ever occurs. Imagine running shutdown(2) on the connection's socket to
                    // cancel a pending send that the peer is currently performing. If this ENOBUFS happens, then
                    // the send may be blocked indefinitely and its CQE never posted. Calling close(2) on that socket
                    // *will not* cancel the inflight send by the way, so don't even bother with that. Only reasonable solution
                    // seems to be a retry. But won't the enqueue_shutdown below also fail when submitting SQES to the kernel
                    // with a similar error?
                    std.log.warn("connection(ip={d}, port={d}, state={any}): shutdown failed due to lack of system resources to perform syscall on socket {d}.", .{
                        connection.remote_ip_address(),
                        connection.port(),
                        connection.state,

                        operation.shutdown.socket,
                    });
                    // NOTE: We retry the operation until it works, otherwise we'll be leaking FDs and not making progress with session teardown.
                    self.enqueue_shutdown(&connection.inflight_operation, operation.shutdown.socket);
                    return;
                },

                error.CANCELED => unreachable,

                error.BADF => unreachable,
                error.INVAL => unreachable,
                error.NOTSOCK => unreachable,
                error.NOTCONN => unreachable,
                else => panic("connection(ip={d}, port={d}, state={any}): socket {d} shutdown failed: {any}.", .{
                    connection.remote_ip_address(),
                    connection.port(),
                    connection.state,

                    operation.shutdown.socket,
                    err,
                }),
            }
            return;
        }

        const session: *Session = self.active_sessions.getPtr(connection.session_id).?;
        session.assert_invariants();

        switch (session.*) {
            .connect => |*connect_session| {
                const client_connection: *Connection = &connect_session.client_tcp_data_plane;
                const server_connection: *Connection = &connect_session.server_tcp_data_plane;

                const opposing_connection = if (connection == client_connection)
                    server_connection
                else if (connection == server_connection)
                    client_connection
                else
                    unreachable;

                assert((client_connection.state == .terminating and client_connection.state.terminating == .transferring) and
                    (server_connection.state == .terminating and server_connection.state.terminating == .transferring));

                const is_socket_owner = connection.socket == operation.shutdown.socket;
                if (is_socket_owner) {
                    assert(!self.pending_clients.contains(connection.socket));
                    assert(!self.pending_clients.contains(opposing_connection.socket));
                    self.enqueue_connection_close(connection);
                } else {
                    assert(opposing_connection.socket == operation.shutdown.socket);
                    self.enqueue_shutdown(&connection.inflight_operation, connection.socket);
                }
            },
            .udp_associate => unreachable, // Shutdown is never used for UDP.
        }
    }

    pub fn handle_connect(self: *Socks5Proxy, completion: *const linux.io_uring_cqe) void {
        const operation: *Operation = @ptrFromInt(completion.user_data);
        assert(operation.* == .connect);
        assert(operation.connect.socket > 2);
        assert(operation.connect.timeout.ts.sec > 0 or operation.connect.timeout.ts.nsec > 0);
        assert(operation.connect.timeout.flags != 0);

        const connection: *Connection = @alignCast(@fieldParentPtr("inflight_operation", operation));
        const is_pending_client = self.pending_clients.contains(connection.socket);
        const is_active_session = self.active_sessions.contains(connection.session_id);
        assert(is_active_session != is_pending_client);

        assert(completion.res <= 0);
        const result: ?OsError = if (completion.res == 0) null else io_utils.io_uring_error(completion.res);

        if (result) |err| {
            switch (connection.negotiated_command) {
                .connect => {
                    std.log.debug("client(ip={d}, port={d}): failed connection to server(ip={d}, port={d}) due to error: {any}", .{
                        connection.remote_ip_address(),
                        connection.port(),
                        net.ip_address_from_posix_address(&operation.connect.address),
                        net.port_from_posix_address(&operation.connect.address),
                        err,
                    });
                    const server_socket = operation.connect.socket;
                    assert(is_pending_client);
                    assert(connection.kind == .client_tcp);
                    assert(connection.state == .command_negotiation);
                    assert(connection.socket != server_socket);
                    defer {
                        assert(connection.socket == server_socket);
                        assert(connection.state == .terminating_with_reply);
                        assert(connection.state.terminating_with_reply != .success);
                        assert(connection.state.terminating_with_reply != .command_not_supported);
                        assert(connection.state.terminating_with_reply != .address_type_not_supported);
                    }
                    switch (err) {
                        error.INTR, error.PROTOTYPE, error.BADF, error.ALREADY => unreachable,
                        error.ISCONN, error.NOTSOCK, error.FAULT, error.AFNOSUPPORT => unreachable,

                        // NOTE: This errno may or may not indicate failure, read the man page for connect(2) for more information.
                        // This errno can only appear for non blocking sockets, or for connect(2) SQEs with the IOSQE_ASYNC flag being set.
                        error.INPROGRESS => unreachable,

                        // We neither use UNIX domain sockets nor a linux version which can encounter a routing cache error.
                        error.AGAIN => unreachable,

                        // NOTE(EADDRINUSE): Although this errno is documented in the man page for connect(2)
                        // it is almost a certainty that it's not going to show up.
                        error.ADDRINUSE, error.ADDRNOTAVAIL, error.ACCES, error.PERM => self.enqueue_connection_reply_for_termination(connection, .socks_server_failure),

                        // NOTE: We enqueue a reply, and immediately store the server's socket in the client's socket field.
                        // The reason we do this is to avoid adding more state than necessary. In the send's callback
                        // we must check whether the connection.socket is the same as the send_operation.socket to know
                        // whether it must be closed as well.
                        error.CONNREFUSED, error.CONNRESET => self.enqueue_connection_reply_for_termination(connection, .connection_refused),

                        error.TIMEDOUT, error.CANCELED => self.enqueue_connection_reply_for_termination(connection, .ttl_expired),
                        error.NETUNREACH => self.enqueue_connection_reply_for_termination(connection, .network_unreachable),
                        error.HOSTUNREACH => self.enqueue_connection_reply_for_termination(connection, .host_unreachable),
                        else => self.enqueue_connection_reply_for_termination(connection, .socks_server_failure),
                    }
                    // NOTE(important): This is a bit of a hack to not have to create another field to store the non-connected server socket.
                    // We send a reply with the reason for termination, and swap out the socket field. The Connection.inflight_operation
                    // will then contain the client's socket, while Connection.socket will contain the server's. On send CQE we can swap them again.
                    // Lookup server_socket_was_created to see how we reset the Connection's socket and continue the termination process.
                    connection.socket = server_socket;
                },

                .udp_associate => unreachable, // There's a single connect in the UDP path and its synchronous.
                else => unreachable,
            }
            return;
        }

        assert(result == null);
        switch (connection.negotiated_command) {
            .connect => {
                const server_socket = operation.connect.socket;
                assert(is_pending_client);
                assert(connection.kind == .client_tcp);
                assert(connection.state == .command_negotiation);
                assert(connection.state.command_negotiation == 0);
                assert(connection.socket != server_socket);

                const buffer_ptr = self.buffer_pool.get_array_ptr_assume_capacity();
                const server_connection = Connection{
                    .kind = .server_tcp,
                    .negotiated_auth_method = connection.negotiated_auth_method,
                    .negotiated_command = connection.negotiated_command,
                    .socket = server_socket,
                    .buffer_ptr = buffer_ptr,
                    .established_at_ns = self.time.monotonic_clock(),
                    .traffic_stats = .{},
                    .session_id = connection.session_id,

                    // Server starts in the .transferring state right away but we don't start reading bytes just yet.
                    .state = .transferring,

                    .remote_address = operation.connect.address,
                    .inflight_operation = undefined,
                };
                assert(!self.pending_clients.contains(server_connection.socket));
                assert(!self.active_sessions.contains(server_connection.session_id));

                // NOTE(IMPORTANT): It is necessary to copy the Connection here before removing it from the hashmap,
                // since the remove() function will overwrite the value.
                var client_connection: Connection = connection.*;
                assert(self.pending_clients.remove(client_connection.socket));

                // NOTE: We don't set the transferring state just yet.
                // We wait for tcp send callback to run and check that command_negotiation state is active and then transition.
                // client_connection.state = .transferring;

                self.active_sessions.putAssumeCapacity(
                    server_connection.session_id,
                    Session{
                        .connect = .{
                            .client_tcp_data_plane = client_connection,
                            .server_tcp_data_plane = server_connection,
                        },
                    },
                );

                std.log.info("established_connect_session(id={d}, client(ip={d}, port={d}), server(ip={d}, port={d})).", .{
                    server_connection.session_id,
                    client_connection.remote_ip_address(),
                    client_connection.port(),

                    server_connection.remote_ip_address(),
                    server_connection.port(),
                });

                const session: *Session = self.active_sessions.getPtr(server_connection.session_id).?;
                session.assert_invariants();
                assert(session.* == .connect);

                // We don't (and won't) support other auth methods.
                assert(client_connection.negotiated_auth_method == .none or client_connection.negotiated_auth_method == .credentials);
                comptime {
                    for (available_auth_methods) |auth_method|
                        assert(auth_method == .none or auth_method == .credentials);
                }

                const send_flags = 0;
                const no_timeout = null; // TODO: Maybe timeout?
                self.enqueue_socket_send(
                    &session.connect.client_tcp_data_plane.inflight_operation,
                    session.connect.client_tcp_data_plane.socket,
                    command_negotiation_success_reply_for_connect[0..],
                    send_flags,
                    no_timeout,
                );
            },
            .udp_associate => unreachable, // There's a single connect in the UDP path and its synchronous.
            else => unreachable,
        }
    }

    pub fn handle_close(self: *Socks5Proxy, completion: *const linux.io_uring_cqe) void {
        const operation: *Operation = @ptrFromInt(completion.user_data);
        assert(operation.* == .close);
        assert(operation.close.fd > 2);

        assert(completion.res <= 0);
        const result: ?OsError = if (completion.res == 0) null else io_utils.io_uring_error(completion.res);
        if (result) |err| {
            @branchHint(.cold);
            switch (err) {
                error.INTR => {}, // man 2 close: "close() must not be called again after an EINTR error".
                error.BADF => unreachable,
                error.NOSPC => unreachable,
                error.DQUOT => unreachable,
                error.IO => unreachable,
                error.CANCELED => unreachable,
                else => std.log.warn("close: unknown error encountered: {any} for fd {d}", .{ err, operation.close.fd }),
            }
            // TODO: Figure out which errors could be caught here and handle them.
            if (err != error.INTR) {
                return;
            }
        }

        // Indicates that the `accept_operation` field was repurposed for a close operation. Usually close operations are tied to a Connection.
        // But since the proxy was at max_clients_count, then there's no place for an additional Connection, instead relying on the pre-existing field for the op.
        const rejected_client_connection = (operation == &self.accept_operation);
        if (rejected_client_connection) {
            assert(!self.pending_clients.contains(operation.close.fd));
            self.enqueue_accept_clients();
            return;
        }

        const connection: *Connection = @alignCast(@fieldParentPtr("inflight_operation", operation));
        // It could be that this `connection`'s inflight_operation is used to close the opposing connection.
        maybe(connection.socket != operation.close.fd);
        assert(connection.state == .terminated or
            connection.state == .terminating or
            (connection.state == .terminating_with_reply and connection.state.terminating_with_reply != .success));

        const is_terminating_session = connection.state == .terminated or
            (connection.state == .terminating and connection.state.terminating == .transferring);

        if (is_terminating_session) {
            const closed_fd = operation.close.fd;
            assert(closed_fd > 2);

            const is_socket_owner = connection.socket == closed_fd;

            const session: *Session = self.active_sessions.getPtr(connection.session_id).?;
            session.assert_invariants();

            switch (session.*) {
                .connect => |*connect_session| {
                    const client_connection: *Connection = &connect_session.client_tcp_data_plane;
                    const server_connection: *Connection = &connect_session.server_tcp_data_plane;
                    assert(connection == client_connection or connection == server_connection);

                    const opposing_connection = if (connection == client_connection)
                        server_connection
                    else if (connection == server_connection)
                        client_connection
                    else
                        unreachable;

                    if (is_socket_owner) {
                        assert(connection.state == .terminating and connection.state.terminating == .transferring);
                        assert(opposing_connection.state == .terminating and opposing_connection.state.terminating == .transferring);
                        connection.state = .terminated;
                        self.enqueue_close(&connection.inflight_operation, opposing_connection.socket);
                    } else {
                        assert(connection.state == .terminated);
                        assert(opposing_connection.state == .terminating and opposing_connection.state.terminating == .transferring);

                        const is_last_cqe = opposing_connection.inflight_operation == .nop;
                        if (is_last_cqe) {
                            @branchHint(.likely);
                            opposing_connection.state = .terminated;
                            self.stop_proxying(session);
                        } else {
                            // NOTE: I purposefuly put this line in both branches to make sure that it is understood
                            // that this state is used to coordinate out of order close/send/recv CQEs.
                            //
                            // It will be used by recv/send callbacks to decide whether session must be torn down.
                            // It is however extremely unlikely for this CQE reordering to occur here.
                            opposing_connection.state = .terminated;

                            assert(opposing_connection.inflight_operation == .send or opposing_connection.inflight_operation == .recv);
                            std.log.warn("session(client(ip={d}, port={d}), server(ip={d}, port={d})): close cqe before send/recv cqe.", .{
                                client_connection.remote_ip_address(),
                                client_connection.port(),

                                server_connection.remote_ip_address(),
                                server_connection.port(),
                            });
                        }
                    }
                },

                .udp_associate => |*udp_associate_session| {
                    const client_udp_data_plane: *UdpConnection = &udp_associate_session.client_udp_data_plane;
                    const servers_udp_data_plane: *UdpConnection = &udp_associate_session.servers_udp_data_plane;
                    const client_tcp_control_plane: *Connection = &udp_associate_session.client_tcp_control_plane;

                    assert(connection == client_tcp_control_plane);
                    assert(client_udp_data_plane.kind == .terminating_client);
                    assert(servers_udp_data_plane.kind == .terminating_servers);
                    // The first ever close just ran. The next step is canceling the udp client's inflight_operations and then closing their sockets.
                    if (is_socket_owner) {
                        self.enqueue_cancel_fd(&connection.inflight_operation, client_udp_data_plane.socket, linux.IORING_ASYNC_CANCEL_ALL);
                    } else {
                        const is_first_udp_close = client_udp_data_plane.socket == closed_fd;
                        if (is_first_udp_close) {
                            self.enqueue_close(&connection.inflight_operation, servers_udp_data_plane.socket);
                        } else {
                            assert(servers_udp_data_plane.socket == closed_fd);
                            self.stop_proxying(session);
                        }
                    }
                },
            }
            return;
        }

        switch (connection.state) {
            .auth_method_negotiation, .auth_sub_negotiation, .transferring, .terminated => unreachable,

            .command_negotiation => {
                const is_server_socket_being_closed = connection.socket != operation.close.fd;
                if (is_server_socket_being_closed) {
                    self.enqueue_connection_reply_for_termination(connection, .socks_server_failure);
                } else {
                    assert(!self.active_sessions.contains(connection.session_id));
                    std.log.debug("client(ip={d}, port={d}, state={any}): removed from pending_clients.", .{
                        connection.remote_ip_address(), connection.port(), connection.state,
                    });
                    self.buffer_pool.put(connection.buffer_ptr);
                    assert(self.pending_clients.remove(connection.socket));
                }
            },

            .terminating_with_reply => |reply| {
                assert(reply != .success);
                maybe(connection.socket == operation.close.fd);
                assert(!self.active_sessions.contains(connection.session_id));
                const is_server_socket_being_closed = connection.socket != operation.close.fd;
                if (is_server_socket_being_closed) {
                    const server_socket = operation.close.fd;
                    assert(!self.pending_clients.contains(server_socket));
                    assert(self.pending_clients.contains(connection.socket));
                    self.enqueue_connection_close(connection);
                } else {
                    std.log.debug("client(ip={d}, port={d}, state={any}): removed from pending_clients.", .{ connection.remote_ip_address(), connection.port(), connection.state });
                    self.buffer_pool.put(connection.buffer_ptr);
                    assert(self.pending_clients.remove(connection.socket));
                }
            },

            .terminating => |phase| {
                assert(phase != .transferring);
                assert(connection.socket == operation.close.fd);
                assert(!self.active_sessions.contains(connection.session_id));
                std.log.debug("client(ip={d}, port={d}, state={any}): removed from pending_clients.", .{ connection.remote_ip_address(), connection.port(), connection.state });
                self.buffer_pool.put(connection.buffer_ptr);
                assert(self.pending_clients.remove(connection.socket));
            },
        }
    }

    pub fn handle_send(self: *Socks5Proxy, completion: *const linux.io_uring_cqe) void {
        const operation: *Operation = @ptrFromInt(completion.user_data);
        assert(operation.* == .send);
        assert(operation.send.socket > 2);
        assert(operation.send.buffer.len > 0);

        const connection: *Connection = @alignCast(@fieldParentPtr("inflight_operation", operation));
        assert(connection.kind == .client_tcp or connection.kind == .server_tcp);

        switch (connection.kind) {
            .client_tcp => self.handle_client_tcp_send(connection, completion),
            .server_tcp => self.handle_server_tcp_send(connection, completion),
            else => unreachable,
        }
    }

    pub fn handle_server_tcp_receive(self: *Socks5Proxy, connection: *Connection, completion: *const linux.io_uring_cqe) void {
        assert(connection.kind == .server_tcp);
        const operation: *Operation = @ptrFromInt(completion.user_data);
        assert(operation.* == .recv);
        assert(operation.recv.socket > 2);
        assert(operation.recv.buffer.len > 0);
        assert(operation.recv.timeout == null);

        assert(connection.socket == operation.recv.socket);
        assert(connection.state == .transferring or
            connection.state == .terminated or
            (connection.state == .terminating and connection.state.terminating == .transferring));

        const session: *Session = self.active_sessions.getPtr(connection.session_id).?;
        session.assert_invariants();
        assert(session.* == .connect);

        const client_connection: *Connection = &session.connect.client_tcp_data_plane;
        const server_connection: *Connection = &session.connect.server_tcp_data_plane;
        assert(connection == server_connection);

        const session_terminating_or_terminated =
            connection.state == .terminated or (connection.state == .terminating and connection.state.terminating == .transferring);

        if (session_terminating_or_terminated) {
            if (server_connection.state == .terminated) {
                assert(client_connection.state == .terminated);
                maybe(self.pending_clients.contains(server_connection.socket));
                maybe(self.pending_clients.contains(client_connection.socket));
            } else {
                // As long as the close callback has not executed (state set to .terminated), then the socket has not been reused elsewhere.
                // The close CQE for a given socket fd is guaranteed to appear before the accept/connect CQE returns the same fd.
                assert(!self.pending_clients.contains(server_connection.socket));
                assert(client_connection.state == .terminated or
                    (client_connection.state == .terminating and client_connection.state.terminating == .transferring));
            }
            const is_last_cqe = server_connection.state == .terminated;
            if (!is_last_cqe) {
                @branchHint(.likely);
                connection.inflight_operation = .{ .nop = {} };
            } else {
                self.stop_proxying(session);
            }
            return;
        }

        assert(connection.state == .transferring);

        const result: OsError!usize = if (completion.res < 0) io_utils.io_uring_error(completion.res) else @intCast(completion.res);
        if (result) |bytes_received| {
            const hit_eof = bytes_received == 0;
            if (!hit_eof) {
                std.log.debug("server(ip={d}, port={d}): recv bytes: {d}.", .{ server_connection.remote_ip_address(), server_connection.port(), bytes_received });
                const send_flags = 0;
                const no_timeout = null;
                self.enqueue_socket_send(
                    &server_connection.inflight_operation,
                    client_connection.socket,
                    server_connection.buffer_ptr[0..bytes_received],
                    send_flags,
                    no_timeout,
                );
            } else {
                @branchHint(.unlikely);
                std.log.debug("server(ip={d}, port={d}): encountered eof. starting session teardown.", .{
                    server_connection.remote_ip_address(),
                    server_connection.port(),
                });
                defer assert((client_connection.state == .terminating and client_connection.state.terminating == .transferring) and
                    (server_connection.state == .terminating and server_connection.state.terminating == .transferring));

                assert(!self.pending_clients.contains(client_connection.socket));
                assert(!self.pending_clients.contains(server_connection.socket));

                client_connection.state = .{ .terminating = .transferring };
                server_connection.state = .{ .terminating = .transferring };
                self.enqueue_shutdown(
                    &server_connection.inflight_operation,
                    client_connection.socket,
                );
            }
        } else |err| {
            switch (err) {
                error.AGAIN, error.BADF, error.INTR, error.INVAL, error.CONNRESET => unreachable,
                error.NOTCONN, error.NOTSOCK, error.OPNOTSUPP, error.TIMEDOUT, error.IO => unreachable,

                error.NOBUFS, error.NOMEM => {
                    std.log.warn("server(ip={d}, port={d}): no system resources when receiving data: {any}.", .{
                        server_connection.remote_ip_address(),
                        server_connection.port(),
                        err,
                    });
                    const no_timeout = null;
                    self.enqueue_socket_recv(
                        &connection.inflight_operation,
                        operation.recv.socket,
                        operation.recv.buffer,
                        operation.recv.flags,
                        no_timeout,
                    );
                },

                else => {
                    std.log.warn("server(ip={d}, port={d}): encountered unexpected error when receiving data {any}. start session teardown.", .{
                        server_connection.remote_ip_address(),
                        server_connection.port(),
                        err,
                    });

                    assert(!self.pending_clients.contains(client_connection.socket));
                    assert(!self.pending_clients.contains(server_connection.socket));

                    client_connection.state = .{ .terminating = .transferring };
                    server_connection.state = .{ .terminating = .transferring };
                    self.enqueue_shutdown(
                        &server_connection.inflight_operation,
                        client_connection.socket,
                    );
                },
            }
        }
    }

    pub fn handle_server_tcp_send(self: *Socks5Proxy, connection: *Connection, completion: *const linux.io_uring_cqe) void {
        assert(connection.kind == .server_tcp);
        const operation: *Operation = @ptrFromInt(completion.user_data);
        assert(operation == &connection.inflight_operation);
        assert(operation.* == .send);
        assert(operation.send.socket > 2);
        assert(operation.send.buffer.len > 0);
        assert(operation.send.timeout == null); // No timeout when sending to clients.

        // All of server_tcp sends are directed to the client socket.
        assert(connection.socket != operation.send.socket);

        // Only three possible states
        assert(connection.state == .transferring or
            connection.state == .terminated or
            (connection.state == .terminating and connection.state.terminating == .transferring));

        // The session must exist for the server's send to happen.
        const session: *Session = self.active_sessions.getPtr(connection.session_id).?;
        session.assert_invariants();
        assert(session.* == .connect);

        const client_connection: *Connection = &session.connect.client_tcp_data_plane;
        const server_connection: *Connection = &session.connect.server_tcp_data_plane;
        assert(connection == server_connection);
        assert(client_connection.socket == operation.send.socket);

        const session_terminating_or_terminated =
            connection.state == .terminated or (connection.state == .terminating and connection.state.terminating == .transferring);

        if (session_terminating_or_terminated) {
            if (server_connection.state == .terminated) {
                assert(client_connection.state == .terminated);
                maybe(self.pending_clients.contains(server_connection.socket));
                maybe(self.pending_clients.contains(client_connection.socket));
            } else {
                // As long as the close callback has not executed (state set to .terminated), then the socket has not been reused elsewhere.
                // The close CQE for a given socket fd is guaranteed to appear before the accept/connect CQE returns the same fd.
                assert(!self.pending_clients.contains(server_connection.socket));
                assert(client_connection.state == .terminated or
                    (client_connection.state == .terminating and client_connection.state.terminating == .transferring));
            }

            const is_last_cqe = server_connection.state == .terminated;
            if (!is_last_cqe) {
                @branchHint(.likely);
                connection.inflight_operation = .{ .nop = {} };
            } else {
                self.stop_proxying(session);
            }
            return;
        }

        assert(connection.state == .transferring);

        const result: OsError!usize = if (completion.res < 0)
            io_utils.io_uring_error(completion.res)
        else
            @intCast(completion.res);

        if (result) |bytes_sent| {
            std.log.debug("server(ip={d}, port={d}): sent bytes: {d}.", .{ connection.remote_ip_address(), connection.port(), bytes_sent });
            // TODO: increment tcp short write counter.
            const is_short_write = bytes_sent < operation.send.buffer.len;
            const no_timeout = null;
            if (is_short_write) {
                self.enqueue_socket_send(
                    &connection.inflight_operation,
                    operation.send.socket,
                    operation.send.buffer[bytes_sent..],
                    operation.send.flags,
                    no_timeout,
                );
            } else {
                const recv_flags = 0;
                self.enqueue_socket_recv(
                    &connection.inflight_operation,
                    connection.socket,
                    connection.buffer_ptr[0..],
                    recv_flags,
                    no_timeout,
                );
            }
        } else |err| {
            switch (err) {
                // NOTE: We never use timeouts for server sends, and the cancelation should prevent us from running the current callback.
                error.CANCELED => unreachable,

                error.NOTSOCK, error.OPNOTSUPP => unreachable,
                error.ISCONN, error.MSGSIZE, error.NOTCONN => unreachable,
                error.ACCES, error.AGAIN, error.ALREADY, error.BADF => unreachable,
                error.DESTADDRREQ, error.FAULT, error.INTR, error.INVAL => unreachable,

                error.NOBUFS, error.NOMEM => {
                    std.log.debug("server(ip={d}, port={d}): encountered system resources problem on send: {any}.", .{
                        server_connection.remote_ip_address(),
                        server_connection.port(),
                        err,
                    });
                    const no_timeout = null;
                    self.enqueue_socket_send(
                        &server_connection.inflight_operation,
                        operation.send.socket,
                        operation.send.buffer,
                        operation.send.flags,
                        no_timeout,
                    );
                },
                else => {
                    if (err == error.PIPE or err == error.CONNRESET) {
                        std.log.debug("server(ip={d}, port={d}): peer reset error {any} during send.", .{
                            server_connection.remote_ip_address(),
                            server_connection.port(),
                            err,
                        });
                    } else {
                        std.log.warn("server(ip={d}, port={d}): encountered unexpected error during send: {any}.", .{
                            server_connection.remote_ip_address(),
                            server_connection.port(),
                            err,
                        });
                    }

                    assert(!self.pending_clients.contains(client_connection.socket));
                    assert(!self.pending_clients.contains(server_connection.socket));

                    client_connection.state = .{ .terminating = .transferring };
                    server_connection.state = .{ .terminating = .transferring };
                    self.enqueue_shutdown(
                        &server_connection.inflight_operation,
                        client_connection.socket,
                    );
                },
            }
        }
    }

    pub fn handle_client_tcp_send(self: *Socks5Proxy, connection: *Connection, completion: *const linux.io_uring_cqe) void {
        assert(connection.kind == .client_tcp);
        const operation: *Operation = @ptrFromInt(completion.user_data);
        assert(operation == &connection.inflight_operation);
        assert(operation.* == .send);

        // Depending on the state of the client's connection, the inflight_operation might be used
        // to send data to either the client's own socket, or the server's socket.
        // We ensure that no misdirected send happens depending on this state.
        switch (connection.state) {
            // All sends before session establishement are directed towards the Connection's own socket.
            .auth_method_negotiation, .auth_sub_negotiation, .command_negotiation => assert(connection.socket == operation.send.socket),

            .terminating_with_reply => |reply| switch (reply) {
                // These errors are sent before server_socket creation and an attempt to make a connection to the server.
                .success, .command_not_supported, .address_type_not_supported => assert(connection.socket == operation.send.socket),

                // These are sent after server_socket was created and an attempt to make a connection has been made.
                // Since we send the reply and overwrite the client Connection's socket with the server_socket to avoid
                // storing more state, then the connection's socket won't match the one we are sending a reply to.
                .ruleset_violation, .network_unreachable, .host_unreachable, .connection_refused, .ttl_expired => assert(connection.socket != operation.send.socket),

                // Catch all error which can be used before or after server_socket creation.
                // Before in the case where socket creation fails.
                // After in the case where socket creation succeeds but the bind(2) / connect(2) fails.
                .socks_server_failure => maybe(connection.socket == operation.send.socket),
            },

            // If we are terminating the transferring phase (which is when the session has been established)
            // then all the Connection's inflight sends are directed to its peer (the server in this instance).
            .terminating => |phase| switch (phase) {
                .transferring => {
                    const session: *Session = self.active_sessions.getPtr(connection.session_id).?;
                    session.assert_invariants();

                    switch (session.*) {
                        .connect => |*connect_session| {
                            std.log.warn("session(client(ip={d}, port={d}), server(ip={d}, port={d})): close cqe before send/recv cqe.", .{
                                connection.remote_ip_address(),
                                connection.port(),

                                session.connect.server_tcp_data_plane.remote_ip_address(),
                                session.connect.server_tcp_data_plane.port(),
                            });

                            assert(connection == &connect_session.client_tcp_data_plane);
                            assert(connection.socket != operation.send.socket);
                        },
                        .udp_associate => unreachable, // No send ever occurs on the TCP socket in the UDP path.
                    }
                },
                .auth_method_negotiation, .auth_sub_negotiation, .command_negotiation => assert(connection.socket == operation.send.socket),
            },

            .terminated, .transferring => {
                const session: *Session = self.active_sessions.getPtr(connection.session_id).?;

                switch (session.*) {
                    .connect => |*connect_session| {
                        assert(connection == &connect_session.client_tcp_data_plane);
                        assert(connection.socket != operation.send.socket);
                    },
                    .udp_associate => unreachable, // No send ever occurs on the TCP socket in the UDP path.
                }
            },
        }

        const session_terminating_or_terminated: bool =
            connection.state == .terminated or (connection.state == .terminating and connection.state.terminating == .transferring);

        if (session_terminating_or_terminated) {
            const session: *Session = self.active_sessions.getPtr(connection.session_id).?;
            assert(session.* == .connect);
            session.assert_invariants();
            assert(connection == &session.connect.client_tcp_data_plane);

            const server_connection: *Connection = &session.connect.server_tcp_data_plane;
            assert(connection.socket != server_connection.socket);
            assert(server_connection.state == .terminated or
                (server_connection.state == .terminating and server_connection.state.terminating == .transferring));

            // This state indicates that the server closed its socket and issued a close on connection.close.
            // If not set then we may safely assert that no new client has been assigned the same socket fd as `connection`.
            const server_terminated = server_connection.state == .terminated;
            if (!server_terminated) {
                assert(connection.state != .terminated);
                assert(!self.pending_clients.contains(connection.socket));
            } else {
                maybe(self.pending_clients.contains(connection.socket));
            }

            // NOTE: This may be the last CQE we see, if so, its handler must take care of session clean up.
            // Otherwise, we simply set the inflight_operation to `nop` to signal to the subsequent CQEs that
            // it is safe to teardown resources associated with the connection. The risk we run in not coordinating
            // the session teardown is that the session can be freed before the Connection runs its callback.
            // So when we receive an CQE for one of its operations we would access freed memory.
            const is_last_cqe = connection.state == .terminated;
            if (!is_last_cqe) {
                @branchHint(.likely);
                connection.inflight_operation = .{ .nop = {} };
            } else {
                self.stop_proxying(session);
            }
            return;
        }

        const result: OsError!usize = if (completion.res < 0)
            io_utils.io_uring_error(completion.res)
        else
            @intCast(completion.res);

        if (result) |bytes_sent| {
            std.log.debug("client(ip={d}, port={d}, state={any}): sent bytes: {any}", .{
                connection.remote_ip_address(), connection.port(), connection.state, operation.send.buffer[0..bytes_sent],
            });
            // NOTE: Not entirely related to send(2), but the UDP payload can be 0 bytes in size.
            // However socks5 has a header per udp message which makes this case impossible when sending to the client.
            // So it must be asserted in the udp path that the udp message is at least sizeof(udp_header).
            assert(bytes_sent > 0);
            switch (connection.state) {
                // Once the client sends us the command negotiation request and we establish a connection
                // to the server, we create the session then send the success reply to the client.
                // TODO: This sent bytes tracking stuff is not needed at all:
                // We can simply compare the `operation.send.buffer.len` with the `bytes_sent` to know if the send was short.
                .command_negotiation => |bytes_so_far| {
                    assert(connection.negotiated_command != .none);

                    // NOTE(IPV6): Once IPv6 is implemented on the client facing socket,
                    // we can start sending these addresses in the reply.
                    const total_command_negotiation_bytes_sent: usize = bytes_sent + bytes_so_far;
                    assert(total_command_negotiation_bytes_sent <= command_negotiation_success_ipv6_reply_message_size);
                    assert(!self.pending_clients.contains(connection.socket));

                    const sent_all_command_reply_bytes = bytes_sent == operation.send.buffer.len;
                    if (sent_all_command_reply_bytes) {
                        assert(total_command_negotiation_bytes_sent == command_negotiation_success_ipv4_reply_message_size or
                            total_command_negotiation_bytes_sent == command_negotiation_success_ipv6_reply_message_size);
                    }
                    defer {
                        if (sent_all_command_reply_bytes) {
                            assert(connection.state == .transferring);
                        } else {
                            assert(connection.state == .command_negotiation);
                            assert(connection.state.command_negotiation == total_command_negotiation_bytes_sent);
                        }
                    }
                    const session: *Session = self.active_sessions.getPtr(connection.session_id).?;
                    if (sent_all_command_reply_bytes) {
                        @branchHint(.likely);
                        connection.state = .transferring;
                        self.start_proxying(session);
                    } else {
                        connection.state.command_negotiation += @intCast(bytes_sent);
                        assert(operation.send.buffer[bytes_sent..].len > 0);
                        self.enqueue_socket_send(
                            &connection.inflight_operation,
                            operation.send.socket,
                            operation.send.buffer[bytes_sent..],
                            operation.send.flags,
                            if (operation.send.timeout) |timeout|
                                .{ .ts = timeout.ts, .flags = timeout.flags }
                            else
                                null,
                        );
                    }
                },

                .auth_method_negotiation => |bytes_so_far| {
                    const auth_method_index = std.mem.findScalar(AuthMethod, &available_auth_methods, connection.negotiated_auth_method);
                    assert(auth_method_index != null);
                    assert(connection.negotiated_command == .none);

                    const total_auth_negotiation_bytes_sent: usize = bytes_so_far + bytes_sent;
                    assert(total_auth_negotiation_bytes_sent <= auth_method_negotiation_reply_message_size);

                    // NOTE: This can also be: bytes_sent == operation.send.buffer.len
                    const sent_all_auth_reply_bytes = total_auth_negotiation_bytes_sent == auth_method_negotiation_reply_message_size;
                    defer {
                        // State either changed, or remained the same but the bytes sent were incremented.
                        if (sent_all_auth_reply_bytes)
                            assert((connection.state == .command_negotiation and connection.state.command_negotiation == 0) or
                                (connection.state == .auth_sub_negotiation and connection.state.auth_sub_negotiation == 0))
                        else
                            assert(connection.state == .auth_method_negotiation and connection.state.auth_method_negotiation > bytes_so_far);
                    }
                    if (sent_all_auth_reply_bytes) {
                        @branchHint(.likely);
                        switch (connection.negotiated_auth_method) {
                            // TODO:
                            // Requires implementing (or stealing) an SPMC for the `io_ring` owning thread
                            // to delegate the hashing to the many consumer threads.
                            // This would also probably require usage of eventfd.
                            // Alternatively I could just use md5 hashing and call it a day.
                            .credentials => {
                                connection.state = .{ .auth_sub_negotiation = 0 };
                                const auth_sub_negotiation_deadline_ns: u64 =
                                    connection.established_at_ns + (constants.max_credentials_method_sub_negotiation_deadline_sec * std.time.ns_per_s);

                                self.enqueue_connection_recv(
                                    connection,
                                    .{
                                        .ts = .{
                                            .sec = @intCast(auth_sub_negotiation_deadline_ns / std.time.ns_per_s),
                                            .nsec = @intCast(auth_sub_negotiation_deadline_ns % std.time.ns_per_s),
                                        },
                                        .flags = linux.IORING_TIMEOUT_ABS | linux.IORING_TIMEOUT_BOOTTIME,
                                    },
                                );
                            },

                            .none => {
                                connection.state = .{ .command_negotiation = 0 };
                                const command_negotiation_deadline_ns: u64 =
                                    connection.established_at_ns + (constants.max_command_negotiation_deadline_sec * std.time.ns_per_s);

                                self.enqueue_connection_recv(
                                    connection,
                                    .{
                                        .ts = .{
                                            .sec = @intCast(command_negotiation_deadline_ns / std.time.ns_per_s),
                                            .nsec = @intCast(command_negotiation_deadline_ns % std.time.ns_per_s),
                                        },
                                        .flags = linux.IORING_TIMEOUT_ABS | linux.IORING_TIMEOUT_BOOTTIME,
                                    },
                                );
                            },

                            else => unreachable,
                        }
                    } else {
                        connection.state.auth_method_negotiation += @intCast(bytes_sent);
                        assert(operation.send.buffer[bytes_sent..].len > 0);
                        self.enqueue_socket_send(
                            &connection.inflight_operation,
                            connection.socket,
                            operation.send.buffer[bytes_sent..],
                            operation.send.flags,
                            if (operation.send.timeout) |timeout| .{
                                .ts = timeout.ts,
                                .flags = timeout.flags,
                            } else null,
                        );
                    }
                },

                .terminating => |phase| {
                    switch (phase) {
                        // NOTE: We don't care about short writes here. They are extremely unlikely to occur in any case since both
                        // `unacceptable_auth_method_reply_message` and `credentials_sub_negotiation_failure_reply_message` are 2 bytes each
                        // and because we close the connection right afterwards anyways.
                        // I'm *almost* tempted to assert on the `bytes_sent` being equal to the length of either of those messages...
                        .auth_method_negotiation => {
                            assert(operation.send.buffer.ptr == &unacceptable_auth_method_reply_message);
                            if (bytes_sent < unacceptable_auth_method_reply_message.len) {
                                // Would be miraculous if this branch is ever reached that's why I'm using log.warn()
                                std.log.warn("client(ip={d}, port={d}): unlikely tcp short write during auth method negotiation.", .{
                                    connection.remote_ip_address(),
                                    connection.port(),
                                });
                            }
                            self.enqueue_connection_close(connection);
                        },
                        .auth_sub_negotiation => {
                            assert(operation.send.buffer.ptr == &credentials_sub_negotiation_failure_reply_message);
                            if (bytes_sent < credentials_sub_negotiation_failure_reply_message.len) {
                                // Would be miraculous if this branch is ever reached that's why I'm using log.warn()
                                std.log.warn("client(ip={d}, port={d}): unlikely tcp short write during credentials sub_negotiation.", .{
                                    connection.remote_ip_address(),
                                    connection.port(),
                                });
                            }
                            self.enqueue_connection_close(connection);
                        },

                        // There are two types of errors which may occur during the command_negotiation phase:
                        // (1) Those that happen *before* the client sent the command_negotiation request.
                        // (2) Those that happen *after* the client sent the command_negotiation request.
                        //
                        // For (1) we set state = terminating.command_negotiation and close the socket without a reply, so we shouldn't hit this path.
                        // For (2) we must set state = terminating_with_reply and reply using build_command_success_reply before closing the client and server socket (if it exists).
                        .command_negotiation => unreachable,

                        // This path is handled at the start of the function by quickly returning from it
                        // and leaving the shutdown and clean up for the peer to finish.
                        .transferring => unreachable,
                    }
                },

                .transferring => {
                    assert(connection.negotiated_command != .none);
                    assert(!self.pending_clients.contains(connection.socket));
                    assert(operation.send.timeout == null);

                    const session: *Session = self.active_sessions.getPtr(connection.session_id).?;
                    assert(session.* == .connect); // No send ever occurs on the TCP socket in the UDP path.
                    assert(operation.send.socket == session.connect.server_tcp_data_plane.socket);

                    const sent_all_bytes = operation.send.buffer.len == bytes_sent;
                    if (sent_all_bytes) {
                        const no_timeout = null;
                        self.enqueue_connection_recv(connection, no_timeout);
                    } else {
                        // TODO: collect metrics for short writes
                        assert(operation.send.buffer[bytes_sent..].len > 0);
                        const no_timeout = null;
                        self.enqueue_socket_send(
                            &connection.inflight_operation,
                            operation.send.socket,
                            operation.send.buffer[bytes_sent..],
                            operation.send.flags,
                            no_timeout,
                        );
                    }
                },

                .terminating_with_reply => |reply| {
                    assert(reply != .success);
                    assert(connection.negotiated_command != .none);
                    assert(!self.active_sessions.contains(connection.session_id));

                    const server_socket_was_created = operation.send.socket != connection.socket;
                    if (server_socket_was_created) {
                        const server_socket = connection.socket;
                        assert(!self.pending_clients.contains(server_socket));
                        assert(reply != .command_not_supported and reply != .address_type_not_supported);
                    } else {
                        assert(self.pending_clients.contains(connection.socket));
                        assert(reply == .socks_server_failure or reply == .command_not_supported or reply == .address_type_not_supported);
                    }

                    const sent_all_command_failure_reply_bytes = bytes_sent == operation.send.buffer.len;
                    if (sent_all_command_failure_reply_bytes) {
                        @branchHint(.likely);
                        if (server_socket_was_created) {
                            const server_socket = connection.socket;
                            const client_socket = operation.send.socket;
                            assert(client_socket != server_socket);
                            // Reset the socket field to its original value and start by closing the server_socket and then the client_socket.
                            connection.socket = client_socket;
                            self.enqueue_close(&connection.inflight_operation, server_socket);
                        } else {
                            // The easy path, the command negotiation failed before server_socket creation.
                            // So we simply close the client socket and free the connection + buffer.
                            self.enqueue_connection_close(connection);
                        }
                    } else {
                        // TODO: Add warn for short tcp send.
                        assert(operation.send.buffer[bytes_sent..].len > 0);
                        self.enqueue_socket_send(
                            &connection.inflight_operation,
                            operation.send.socket,
                            operation.send.buffer[bytes_sent..],
                            operation.send.flags,
                            if (operation.send.timeout) |timeout| .{
                                .ts = timeout.ts,
                                .flags = timeout.flags,
                            } else null,
                        );
                    }
                },

                else => {},
            }
        } else |err| {
            switch (err) {
                error.NOTSOCK, error.OPNOTSUPP => unreachable,
                error.ISCONN, error.MSGSIZE, error.NOTCONN => unreachable,
                error.ACCES, error.AGAIN, error.ALREADY, error.BADF => unreachable,
                error.DESTADDRREQ, error.FAULT, error.INTR, error.INVAL => unreachable,

                error.CANCELED => {
                    std.log.debug("client(ip={d}, port={d}): send operation timed out when sending command reply.", .{
                        connection.remote_ip_address(),
                        connection.port(),
                    });
                    // The only time we use a timeout for a send is when sending a reply, it's required by the RFC.
                    assert(connection.state == .terminating_with_reply);

                    const reply = connection.state.terminating_with_reply;
                    assert(reply != .success);
                    assert(!self.active_sessions.contains(connection.session_id));

                    const server_socket_was_created = operation.send.socket != connection.socket;
                    if (server_socket_was_created) {
                        const server_socket = connection.socket;
                        const client_socket = operation.send.socket;
                        assert(connection.negotiated_command != .none);
                        assert(self.pending_clients.contains(client_socket));
                        assert(!self.pending_clients.contains(server_socket));
                        // Further restrict the possible replies after server_socket was created.
                        assert(reply != .command_not_supported and reply != .address_type_not_supported);
                    } else {
                        maybe(connection.negotiated_command != .none);
                        assert(self.pending_clients.contains(connection.socket));
                        assert(reply == .socks_server_failure or // Could be encountered if the socket creation fails.
                            reply == .command_not_supported or reply == .address_type_not_supported);
                    }

                    if (server_socket_was_created) {
                        const server_socket = connection.socket;
                        const client_socket = operation.send.socket;
                        connection.socket = client_socket; // NOTE(important): Undoing the hack.
                        self.enqueue_close(&connection.inflight_operation, server_socket);
                    } else {
                        self.enqueue_connection_close(connection);
                    }
                },

                error.NOBUFS, error.NOMEM => {
                    std.log.debug("client(ip={d}, port={d}): encountered system resources problem on send: {any}. retrying the operation.", .{
                        connection.remote_ip_address(),
                        connection.port(),
                        err,
                    });
                    self.enqueue_socket_send(
                        &connection.inflight_operation,
                        operation.send.socket,
                        operation.send.buffer,
                        operation.send.flags,
                        if (operation.send.timeout) |timeout|
                            .{ .flags = timeout.flags, .ts = timeout.ts }
                        else
                            null,
                    );
                },

                else => {
                    // Could be (error.PIPE | error.CONNRESET) or some other error.
                    if (err == error.PIPE or err == error.CONNRESET) {
                        std.log.debug("client(ip={d}, port={d}, state={any}): encountered send error: {any}.", .{
                            connection.remote_ip_address(), connection.port(), connection.state, err,
                        });
                    } else {
                        std.log.warn("client(ip={d}, port={d}, state={any}): unexpected send error: {any}.", .{
                            connection.remote_ip_address(), connection.port(), connection.state, err,
                        });
                    }
                    defer assert(connection.state == .terminating or
                        (connection.state == .terminating_with_reply and connection.state.terminating_with_reply != .success));
                    if (self.active_sessions.getPtr(connection.session_id)) |session| {
                        // NOTE(BIND): Not going to be implemented.
                        session.assert_invariants();

                        switch (session.*) {
                            .connect => |*connect_session| {
                                assert(connection.state == .transferring);
                                assert(connection.negotiated_command != .none);
                                assert(!self.pending_clients.contains(connection.socket));

                                connect_session.client_tcp_data_plane.state = .{ .terminating = .transferring };
                                connect_session.server_tcp_data_plane.state = .{ .terminating = .transferring };
                                self.enqueue_shutdown(
                                    &connection.inflight_operation,
                                    connect_session.server_tcp_data_plane.socket,
                                );
                            },
                            .udp_associate => |*udp_associate_session| {
                                const client_udp_data_plane: *UdpConnection = &udp_associate_session.client_udp_data_plane;
                                const servers_udp_data_plane: *UdpConnection = &udp_associate_session.servers_udp_data_plane;
                                const client_tcp_control_plane: *Connection = &udp_associate_session.client_tcp_control_plane;

                                assert(connection == client_tcp_control_plane);
                                client_udp_data_plane.kind = .terminating_client;
                                servers_udp_data_plane.kind = .terminating_servers;
                                connection.state = .{ .terminating = .transferring };
                                self.enqueue_close(&connection.inflight_operation, connection.socket);
                            },
                        }
                    } else {
                        assert(self.pending_clients.contains(connection.socket));
                        switch (connection.state) {
                            .auth_method_negotiation, .auth_sub_negotiation, .command_negotiation => {
                                const phase: ConnectionPhase = switch (connection.state) {
                                    .auth_method_negotiation => .auth_method_negotiation,
                                    .auth_sub_negotiation => .auth_sub_negotiation,
                                    .command_negotiation => .command_negotiation,
                                    else => unreachable,
                                };
                                connection.state = .{ .terminating = phase };
                                self.enqueue_connection_close(connection);
                            },

                            .terminating_with_reply => |reply| {
                                assert(reply != .success);
                                self.enqueue_connection_close(connection);
                            },

                            .terminating => |phase| switch (phase) {
                                .transferring => unreachable,
                                .command_negotiation => unreachable,
                                .auth_method_negotiation, .auth_sub_negotiation => self.enqueue_connection_close(connection),
                            },

                            // These are post session establishement states. (Along with terminating.transferring).
                            .transferring, .terminated => unreachable,
                        }
                    }
                },
            }
        }
    }

    pub fn handle_recv(self: *Socks5Proxy, completion: *const linux.io_uring_cqe) void {
        const operation: *Operation = @ptrFromInt(completion.user_data);
        assert(operation.* == .recv);
        assert(operation.recv.socket > 2);
        assert(operation.recv.buffer.len > 0);

        // NOTE: The alignement of an Operation is lower than that of the Connection which embeds it, so although we are certain
        // that Operation(s) are embedded within Connection(s) we still have to ensure to the compiler that the result of subtracting
        // the Operation's offset (relative to the Connection) from its address will result in an aligned Connection address.
        const connection: *Connection = @alignCast(@fieldParentPtr("inflight_operation", operation));
        assert(connection.kind == .client_tcp or connection.kind == .server_tcp);

        switch (connection.kind) {
            .client_tcp => self.handle_client_tcp_receive(connection, completion),
            .server_tcp => self.handle_server_tcp_receive(connection, completion),
            else => unreachable, // For UDP, use recvmsg / recvmmsg.
        }
    }

    pub fn handle_sendmsg_with_src(self: *Socks5Proxy, completion: *const linux.io_uring_cqe) void {
        const operation: *Operation = @ptrFromInt(completion.user_data);
        assert(operation.* == .sendmsg_with_src);

        // Client could send a 0 byte payload to the server.
        maybe(operation.sendmsg_with_src.iovec.len == 0);
        assert(operation.sendmsg_with_src.socket.* > 2);

        const servers_udp_connection: *const UdpConnection = @alignCast(@fieldParentPtr("socket", operation.sendmsg_with_src.socket));
        assert(servers_udp_connection.kind == .servers or servers_udp_connection.kind == .terminating_servers);

        const session: *Session = self.active_sessions.getPtr(servers_udp_connection.session_id).?;
        session.assert_invariants();

        const udp_session = &session.udp_associate;
        assert(!self.pending_clients.contains(udp_session.client_tcp_control_plane.socket));
        assert(!self.pending_clients.contains(udp_session.client_udp_data_plane.socket));
        assert(!self.pending_clients.contains(udp_session.servers_udp_data_plane.socket));

        const client_udp_connection: *UdpConnection = &udp_session.client_udp_data_plane;
        if (client_udp_connection.kind == .terminating_client) {
            client_udp_connection.inflight_operations_ref_count -= 1;

            const is_last_cqe = client_udp_connection.inflight_operations_ref_count == 0 and servers_udp_connection.inflight_operations_ref_count == 0 and
                udp_session.client_tcp_control_plane.inflight_operation == .nop;

            if (is_last_cqe) {
                self.enqueue_close(&udp_session.client_tcp_control_plane.inflight_operation, udp_session.client_udp_data_plane.socket);
            }
            return;
        }

        const operation_index: usize = utils.get_slice_item_ptr_index(Operation, client_udp_connection.inflight_operations, operation);
        const buffer_size: usize = constants.total_buffer_size / self.config.max_udp_destinations;
        const result: OsError!usize = if (completion.res < 0) io_utils.io_uring_error(completion.res) else @intCast(completion.res);

        if (result) |bytes_sent| {
            // TODO(udp): Add metrics for udp session
            std.log.debug("udp_connection(socket={d}, session_id={d}): send_with_source: sent bytes: {d}", .{
                servers_udp_connection.socket, servers_udp_connection.session_id, bytes_sent,
            });
        } else |err| {
            // TODO(udp): Add metrics for dropped messages for the udp session
            // TODO: Check if there any other sendmsg errors that we can't recover from.
            switch (err) {
                error.OPNOTSUPP, error.BADF, error.NOTSOCK, error.FAULT, error.INVAL, error.INTR => unreachable,
                error.NOTCONN, error.PIPE, error.ISCONN, error.CONNRESET, error.DESTADDRREQ, error.ALREADY => unreachable,

                error.ACCES, error.MSGSIZE, error.AGAIN, error.NOBUFS, error.NOMEM => {
                    std.log.warn("client_udp_connection(socket={d}, session_id={d}): sendmsg failure: {any}.", .{
                        client_udp_connection.socket, client_udp_connection.session_id, err,
                    });
                },
                else => std.log.err("client_udp_connection(socket={d}, session_id={d}): failed sendmsg with an unexpected error: {any}.", .{
                    client_udp_connection.socket, client_udp_connection.session_id, err,
                }),
            }
        }
        const recvmsg_flags = 0;
        const buffer_pos = operation_index * buffer_size;
        self.enqueue_recvmsg(
            &client_udp_connection.inflight_operations[operation_index],
            &client_udp_connection.socket,
            client_udp_connection.buffer_ptr[buffer_pos .. buffer_pos + buffer_size],
            recvmsg_flags,
        );
    }

    pub fn handle_sendmsg(self: *Socks5Proxy, completion: *const linux.io_uring_cqe) void {
        const operation: *Operation = @ptrFromInt(completion.user_data);
        assert(operation.* == .sendmsg);

        assert(operation.sendmsg.socket.* > 2);

        // NOTE: The `operation` belongs to the servers_connection but the socket pointer is for the client.
        const client_udp_connection: *const UdpConnection = @alignCast(@fieldParentPtr("socket", operation.sendmsg.socket));
        assert(client_udp_connection.kind == .client or client_udp_connection.kind == .terminating_client);

        const session: *Session = self.active_sessions.getPtr(client_udp_connection.session_id).?;
        session.assert_invariants();

        var udp_session = &session.udp_associate;
        assert(!self.pending_clients.contains(udp_session.client_tcp_control_plane.socket));
        assert(!self.pending_clients.contains(udp_session.client_udp_data_plane.socket));
        assert(!self.pending_clients.contains(udp_session.servers_udp_data_plane.socket));

        assert(operation.sendmsg.iov[0].len == constants.minimum_udp_message_header_size or
            operation.sendmsg.iov[0].len == constants.maximum_udp_message_header_size);

        maybe(operation.sendmsg.iov[1].len > 0);
        assert(operation.sendmsg.msghdr.iovlen == 2);

        const servers_udp_connection: *UdpConnection = &udp_session.servers_udp_data_plane;
        if (servers_udp_connection.kind == .terminating_servers) {
            servers_udp_connection.inflight_operations_ref_count -= 1;

            const is_last_cqe = servers_udp_connection.inflight_operations_ref_count == 0 and client_udp_connection.inflight_operations_ref_count == 0 and
                udp_session.client_tcp_control_plane.inflight_operation == .nop;

            if (is_last_cqe) {
                self.enqueue_close(&udp_session.client_tcp_control_plane.inflight_operation, udp_session.client_udp_data_plane.socket);
            }
            return;
        }

        // Asserts that the operation is within bounds for the server_connection.
        const operation_index: usize = utils.get_slice_item_ptr_index(Operation, servers_udp_connection.inflight_operations, operation);
        const buffer_size: usize = constants.total_buffer_size / self.config.max_udp_destinations;

        const result: OsError!usize = if (completion.res < 0) io_utils.io_uring_error(completion.res) else @intCast(completion.res);
        if (result) |bytes_sent| {
            // If the send was successful, then the total amount of bytes
            // sent is going to be greater than zero (due to the header).
            assert(bytes_sent > 0);
        } else |err| {
            // TODO(udp): Add metrics for dropped messages for the udp session
            // TODO: Check if there any other sendmsg errors that we can't recover from.
            switch (err) {
                error.OPNOTSUPP, error.BADF, error.NOTSOCK, error.FAULT, error.INVAL, error.INTR => unreachable,
                error.NOTCONN, error.PIPE, error.ISCONN, error.CONNRESET, error.DESTADDRREQ, error.ALREADY => unreachable,

                error.ACCES, error.MSGSIZE, error.AGAIN, error.NOBUFS, error.NOMEM => std.log.warn("servers_udp_connection(socket={d}, session_id={d}): sendmsg failure: {any}.", .{
                    servers_udp_connection.socket, servers_udp_connection.session_id, err,
                }),
                else => std.log.err("servers_udp_connection(socket={d}, session_id={d}): failed sendmsg with an unexpected error: {any}.", .{
                    servers_udp_connection.socket, servers_udp_connection.session_id, err,
                }),
            }
        }
        const recvmsg_flags = 0;
        const buffer_pos = operation_index * buffer_size;
        self.enqueue_servers_recvmsg(
            &servers_udp_connection.inflight_operations[operation_index],
            &servers_udp_connection.socket,
            servers_udp_connection.buffer_ptr[buffer_pos .. buffer_pos + buffer_size],
            recvmsg_flags,
        );
    }

    const ClientUdpMessageError = error{
        ForbiddenTargetPort,
        ForbiddenTargetAddress,
    } || UdpMessageError;

    pub fn parse_and_validate_udp_client_message(self: *Socks5Proxy, buffer: []const u8) ClientUdpMessageError!UdpMessage {
        const client_udp_message = try UdpMessage.init(buffer);
        maybe(client_udp_message.data.len == 0);

        const is_forbidden_port = std.mem.findScalar(u16, self.config.forbidden_dst_ports, client_udp_message.port) != null;
        if (is_forbidden_port) return error.ForbiddenTargetPort;

        const is_forbidden_address = switch (client_udp_message.address) {
            .ipv4 => |address| std.mem.findScalar(u32, self.config.forbidden_dst_ipv4_addresses, address) != null,
            .ipv6 => |address| std.mem.findScalar(u128, self.config.forbidden_dst_ipv6_addresses, address) != null,
        };
        if (is_forbidden_address) return error.ForbiddenTargetAddress;
        return client_udp_message;
    }

    pub fn handle_recvmsg(self: *Socks5Proxy, completion: *const linux.io_uring_cqe) void {
        const operation: *Operation = @ptrFromInt(completion.user_data);
        assert(operation.* == .recvmsg);

        assert(operation.recvmsg.socket.* > 2);
        assert(operation.recvmsg.buffer.len > 0);

        assert(constants.total_buffer_size % self.config.max_udp_destinations == 0);
        const buffer_size: usize = constants.total_buffer_size / self.config.max_udp_destinations;

        const udp_connection: *UdpConnection = @alignCast(@fieldParentPtr("socket", operation.recvmsg.socket));
        const operation_index: usize = utils.get_slice_item_ptr_index(Operation, udp_connection.inflight_operations, operation);
        assert(!self.pending_clients.contains(udp_connection.socket));
        assert(operation == &udp_connection.inflight_operations[operation_index]);

        const session: *Session = self.active_sessions.getPtr(udp_connection.session_id).?;
        session.assert_invariants();
        assert(session.* == .udp_associate);

        const udp_session = &session.udp_associate;
        const is_client_connection = udp_connection.kind == .client or udp_connection.kind == .terminating_client;
        if (is_client_connection) {
            assert(operation.recvmsg.buffer.len == buffer_size);
            assert(udp_connection == &udp_session.client_udp_data_plane);
        } else {
            assert(operation.recvmsg.buffer.len != buffer_size);
            assert(udp_connection == &udp_session.servers_udp_data_plane);
        }

        if (udp_connection.kind == .terminating_servers or udp_connection.kind == .terminating_client) {
            udp_connection.inflight_operations_ref_count -= 1;

            const is_last_cqe =
                udp_session.client_udp_data_plane.inflight_operations_ref_count == 0 and
                udp_session.servers_udp_data_plane.inflight_operations_ref_count == 0 and
                udp_session.client_tcp_control_plane.inflight_operation == .nop;

            if (is_last_cqe) {
                self.enqueue_close(&udp_session.client_tcp_control_plane.inflight_operation, udp_session.client_udp_data_plane.socket);
            }
            return;
        }

        const result: OsError!usize = if (completion.res < 0) io_utils.io_uring_error(completion.res) else @intCast(completion.res);
        if (result) |bytes_received| {
            std.log.debug("udp_connection(socket={d}, session_id={d}): recv bytes: {d}", .{ udp_connection.socket, udp_connection.session_id, bytes_received });
            assert(bytes_received <= operation.recvmsg.buffer.len);
            const buffer_pos = operation_index * buffer_size;
            const operation_buffer = udp_connection.buffer_ptr[buffer_pos .. buffer_pos + buffer_size];
            if (is_client_connection) {
                // Checks for client address validity. Becomes unnecessary after connecting
                // and having drained the socket buffers from all the pending messages.
                const msg_source_address: PosixAddress = operation.recvmsg.remote_address;
                if (udp_connection.remote_address) |client_remote_address| {
                    const is_valid_source_address = net.equal_posix_addresses(
                        &msg_source_address,
                        &client_remote_address,
                    );
                    if (!is_valid_source_address) {
                        std.log.debug("client_udp_connection(socket={d}, session_id={d}): packet from unknown client source: {any}", .{
                            udp_connection.socket, udp_connection.session_id, msg_source_address,
                        });
                        const recvmsg_flags = 0;
                        self.enqueue_recvmsg(
                            &udp_connection.inflight_operations[operation_index],
                            &udp_connection.socket,
                            operation_buffer,
                            recvmsg_flags,
                        );
                        return;
                    } else {
                        // Simply drop the packet if the source address is not valid.
                    }
                } else {
                    // A valid client address here would be equal to the one used by
                    // the client during session establishement.
                    const expected_address: PosixAddress = udp_session.client_tcp_control_plane.remote_address;
                    if (net.same_address(&msg_source_address, &expected_address)) {
                        udp_connection.remote_address = msg_source_address;

                        net.connect_socket(udp_connection.socket, udp_connection.remote_address.?) catch |err| {
                            std.log.debug("client_udp_connection(socket={d}, session_id={d}): failed connecting to: {any}. reason: {any}", .{
                                udp_connection.socket, udp_connection.session_id, msg_source_address, err,
                            });
                            const recvmsg_flags = 0;
                            self.enqueue_recvmsg(
                                &udp_connection.inflight_operations[operation_index],
                                &udp_connection.socket,
                                operation_buffer,
                                recvmsg_flags,
                            );
                            return;
                        };
                    } else {
                        std.log.debug("client_udp_connection(socket={d}, session_id={d}): packet from unknown client source: {any}", .{
                            udp_connection.socket, udp_connection.session_id, msg_source_address,
                        });
                        const recvmsg_flags = 0;
                        self.enqueue_recvmsg(
                            &udp_connection.inflight_operations[operation_index],
                            &udp_connection.socket,
                            operation_buffer,
                            recvmsg_flags,
                        );
                        return;
                    }
                }

                const udp_message: []u8 = operation.recvmsg.buffer[0..bytes_received];
                const client_udp_message = self.parse_and_validate_udp_client_message(udp_message) catch |err| {
                    std.log.debug("client_udp_connection(socket={d}, session_id={d}): invalid client udp message: {any}", .{
                        udp_connection.socket, udp_connection.session_id, err,
                    });
                    const recvmsg_flags = 0;
                    self.enqueue_recvmsg(
                        &udp_connection.inflight_operations[operation_index],
                        &udp_connection.socket,
                        operation_buffer,
                        recvmsg_flags,
                    );
                    return;
                };

                const sendmsg_flags = 0;
                // If the client is sending data to an IPv6, we must use an IPv6 address for the outgoing packet.
                var source_address: PosixAddress = undefined;
                _ = switch (client_udp_message.address) {
                    .ipv4 => address_to_posix(&IP_Address{ .ip4 = self.config.ipv4_address }, &source_address),
                    .ipv6 => address_to_posix(&IP_Address{ .ip6 = self.config.ipv6_address }, &source_address),
                };
                self.enqueue_sendmsg_with_src(
                    &udp_connection.inflight_operations[operation_index],
                    &udp_session.servers_udp_data_plane.socket,
                    client_udp_message.data,
                    sendmsg_flags,
                    source_address,
                    client_udp_message.destination_address(),
                );
                const server_address: u128 = switch (client_udp_message.address) {
                    .ipv6 => |address| address,
                    // NOTE: These are known as IPv4-compatible IPv6 addresses,
                    // which are not to be confused with IPv4-mapped IPv6 addresses.
                    //
                    // They were deprecated by RFC 4291, we can safely use them
                    // to store u32s as u128s without the need to map them.
                    // Source: https://www.rfc-editor.org/info/rfc4291/#section-2.5.5
                    .ipv4 => |address| @as(u128, address),
                };
                const server_activity = ServerActivity{ .address = server_address, .port = client_udp_message.port, .timestamp_ns = self.time.monotonic_clock() };
                const server_was_updated = udp_session.update_or_add_server_activity(&server_activity);
                _ = server_was_updated;
            } else {
                const remote_address: *const PosixAddress = &operation.recvmsg.remote_address;
                // NOTE: The servers facing socket is dual-stack. On recvmsg the `remote_address`'s family
                // will always be AF_INET6 since we indicate this when enqueuing the syscall using `namelen`
                // and also the fact that ipv4 addresses are mapped to be ipv6.
                assert(remote_address.any.family == linux.AF.INET6);
                assert(operation.recvmsg.msghdr.namelen == @sizeOf(linux.sockaddr.in6));

                const server_activity = ServerActivity{
                    // NOTE: sockaddr.in6.addr is stored as big endian: https://man7.org/linux/man-pages/man3/sockaddr_in.3type.html
                    .address = std.mem.readInt(u128, &remote_address.in6.addr, .big),
                    .port = std.mem.bigToNative(u16, remote_address.in6.port),
                    .timestamp_ns = self.time.monotonic_clock(),
                };
                const server_exists = udp_session.update_server_activity(&server_activity);
                if (!server_exists) {
                    // We can safely drop the packet here since it doesn't exist in the allowed
                    // remotes or has has been flushed by newer entries added by the client.
                    std.log.debug("servers_udp_connection(socket={d}, session_id={d}): dropping packet from unknown server: {any}", .{
                        udp_connection.socket, udp_connection.session_id, server_activity,
                    });
                    const recvmsg_flags = 0;
                    self.enqueue_servers_recvmsg(&udp_connection.inflight_operations[operation_index], &udp_connection.socket, operation_buffer, recvmsg_flags);
                } else {
                    // NOTE: If the server exists in the LRU cache, then the client
                    // must have added it and thus its address must not be null.
                    assert(udp_session.client_udp_data_plane.remote_address != null);

                    const recv_buffer = operation.recvmsg.buffer;
                    assert(&recv_buffer[0] == &operation_buffer[constants.maximum_udp_message_header_size..][0]);
                    const header_size = serialize_udp_message_header(
                        operation_buffer[0..constants.maximum_udp_message_header_size],
                        server_activity.address,
                        server_activity.port,
                    );
                    const header = operation_buffer[0..header_size];
                    const sendmsg_flags = 0;
                    self.enqueue_sendmsg_to_client(
                        &udp_connection.inflight_operations[operation_index],
                        &udp_session.client_udp_data_plane.socket,
                        [2][]u8{ header, recv_buffer[0..bytes_received] },
                        sendmsg_flags,
                        udp_session.client_udp_data_plane.remote_address.?,
                    );
                }
            }
        } else |err| {
            switch (err) {
                error.MSGSIZE, error.IO, error.OPNOTSUPP, error.CONNRESET => unreachable,
                error.NOTSOCK, error.NOTCONN, error.INVAL, error.INTR, error.FAULT, error.BADF, error.AGAIN => unreachable,

                // log and retry.
                error.CONNREFUSED, error.NETDOWN, error.NETUNREACH, error.HOSTUNREACH, error.NOBUFS, error.NOMEM => {
                    std.log.warn("udp_connection(socket={d}, session_id={d}): recvmsg transient network/system error: {any}", .{
                        udp_connection.socket, udp_connection.session_id, err,
                    });
                },
                else => {
                    std.log.err("udp_connection(socket={d}, session_id={d}): recmvsg unexpected error: {any}", .{
                        udp_connection.socket, udp_connection.session_id, err,
                    });
                },
            }
            const recvmsg_flags = 0;
            const buffer_pos = operation_index * buffer_size;
            const operation_buffer = udp_connection.buffer_ptr[buffer_pos .. buffer_pos + buffer_size];
            if (is_client_connection) {
                self.enqueue_recvmsg(operation, operation.recvmsg.socket, operation_buffer, recvmsg_flags);
            } else {
                self.enqueue_servers_recvmsg(operation, operation.recvmsg.socket, operation_buffer, recvmsg_flags);
            }
        }
    }

    pub fn handle_client_tcp_receive(self: *Socks5Proxy, connection: *Connection, completion: *const linux.io_uring_cqe) void {
        assert(connection.kind == .client_tcp);
        const operation: *Operation = @ptrFromInt(completion.user_data);
        assert(operation == &connection.inflight_operation);
        assert(operation.* == .recv);

        // Unlike sends, only a socket's owning Connection may use recv(2) on it to read bytes from it.
        // That is, when a Connection's inflight_operation generates a CQE, only that CQE's handler
        // is allowed to issue receives on that socket using that Connection's inflight_operation.
        switch (connection.state) {
            .auth_method_negotiation, .auth_sub_negotiation, .command_negotiation, .terminating_with_reply => assert(connection.socket == operation.recv.socket),

            .terminating => |phase| switch (phase) {
                // The peer can set the terminating state for us after the session has been established.
                .transferring => assert(connection.socket == operation.recv.socket),

                // Before the session has been established, only a CQE for the Connection can set its state:
                // We should therefore not issue another recv(2) after having set the state to terminating.
                .auth_method_negotiation, .auth_sub_negotiation, .command_negotiation => unreachable,
            },

            // We must check the state within every send/recv handler and stop issuing further syscalls to avoid generating further CQEs.
            // An earlier receive should've been canceled and a CQE posted. During the posting of such an CQE,
            // we must check that we are `terminating` and stop queueing more syscalls before we are moved into a `terminated` state.
            .terminated => assert(connection.socket == operation.recv.socket),

            .transferring => assert(connection.socket == operation.recv.socket),
        }

        // NOTE: See the other occurence of this variable and read its documentation for details.
        const session_terminating_or_terminated: bool =
            connection.state == .terminated or (connection.state == .terminating and connection.state.terminating == .transferring);

        if (session_terminating_or_terminated) {
            const session: *Session = self.active_sessions.getPtr(connection.session_id).?;
            // Only the current callback is allowed to set terminating for this *Connection so it can't execute twice and hit this path.
            assert(session.* == .connect);
            assert(connection == &session.connect.client_tcp_data_plane);

            const server_connection: *Connection = &session.connect.server_tcp_data_plane;
            assert(connection.socket != server_connection.socket);

            assert(server_connection.state == .terminated or
                (server_connection.state == .terminating and server_connection.state.terminating == .transferring));

            // NOTE: see other occurence of this variable for explanation.
            const server_terminated = server_connection.state == .terminated;
            if (!server_terminated) {
                assert(connection.state != .terminated);
                assert(!self.pending_clients.contains(connection.socket));
            } else {
                maybe(self.pending_clients.contains(connection.socket));
            }

            const is_last_cqe = connection.state == .terminated;
            if (!is_last_cqe) {
                @branchHint(.likely);
                connection.inflight_operation = .{ .nop = {} };
            } else {
                self.stop_proxying(session);
            }
            return;
        }

        const result: OsError!usize = if (completion.res < 0)
            io_utils.io_uring_error(completion.res)
        else
            @intCast(completion.res);

        if (result) |bytes_received| {
            std.log.debug("client(ip={d}, port={d}, state={any}): recv bytes: {any}", .{ connection.remote_ip_address(), connection.port(), connection.state, operation.recv.buffer[0..bytes_received] });

            if (bytes_received > 0) {
                switch (connection.state) {
                    .auth_method_negotiation => |bytes_so_far| {
                        assert(connection.negotiated_command == .none);
                        assert(connection.negotiated_auth_method == .none);
                        assert(self.pending_clients.contains(connection.socket));
                        assert(!self.active_sessions.contains(connection.session_id));

                        const total_auth_negotiation_bytes_received = bytes_so_far + bytes_received;
                        if (total_auth_negotiation_bytes_received <= auth_method_negotiation_request_message_max_size) {
                            connection.state.auth_method_negotiation = @intCast(bytes_received);
                            self.handle_client_auth_method_negotiation(connection);
                        } else {
                            // TODO: rate limit / ban.
                            std.log.debug("client(ip={d}, port={d}): sent too many bytes during auth method negotiation.", .{
                                connection.remote_ip_address(),
                                connection.port(),
                            });
                            connection.state = .{ .terminating = .auth_method_negotiation };
                            self.enqueue_connection_close(connection);
                        }
                    },

                    .auth_sub_negotiation => |bytes_so_far| {
                        assert(connection.negotiated_command == .none);
                        assert(connection.negotiated_auth_method != .none);
                        assert(self.pending_clients.contains(connection.socket));
                        assert(!self.active_sessions.contains(connection.session_id));

                        const total_sub_negotiation_bytes_received = bytes_so_far + bytes_received;
                        switch (connection.negotiated_auth_method) {
                            .credentials => {
                                // NOTE: It is possible to use MSG_WAITALL to wait for the minimum viable size amount of bytes.
                                if (total_sub_negotiation_bytes_received <= credentials_sub_negotiation_request_message_max_size) {
                                    connection.state.auth_sub_negotiation += @intCast(bytes_received);
                                    self.handle_client_credentials_sub_negotiation(connection);
                                } else {
                                    std.log.debug("client(ip={d}, port={d}): sent too many bytes during auth method negotiation.", .{
                                        connection.remote_ip_address(),
                                        connection.port(),
                                    });
                                    connection.state = .{ .terminating = .auth_sub_negotiation };
                                    self.enqueue_connection_close(connection);
                                }
                            },
                            else => unreachable,
                        }
                    },

                    .command_negotiation => |bytes_so_far| {
                        assert(connection.negotiated_command == .none);
                        assert(self.pending_clients.contains(connection.socket));
                        assert(!self.active_sessions.contains(connection.session_id));

                        switch (connection.negotiated_auth_method) {
                            .none, .credentials => {
                                // NOTE: It is possible to use MSG_WAITALL to wait for the minimum viable amount of bytes.
                                const total_command_negotiation_bytes_received = bytes_so_far + bytes_received;
                                if (total_command_negotiation_bytes_received <= command_negotiation_request_message_max_size) {
                                    connection.state.command_negotiation += @intCast(bytes_received);
                                    self.handle_client_command_negotiation(connection);
                                } else {
                                    std.log.debug("client(ip={d}, port={d}): sent too many bytes during command negotiation.", .{
                                        connection.remote_ip_address(),
                                        connection.port(),
                                    });
                                    connection.state = .{ .terminating = .command_negotiation };
                                    self.enqueue_connection_close(connection);
                                }
                            },
                            else => unreachable,
                        }
                    },

                    .transferring => {
                        assert(connection.negotiated_command != .none);
                        assert(!self.pending_clients.contains(connection.socket));

                        const session: *Session = self.active_sessions.getPtr(connection.session_id).?;
                        session.assert_invariants();

                        switch (session.*) {
                            .connect => |*connect_session| {
                                const client_connection: *Connection = &connect_session.client_tcp_data_plane;
                                const server_connection: *Connection = &connect_session.server_tcp_data_plane;
                                assert(connection == client_connection);

                                const send_flags = 0;
                                const no_timeout = null;
                                self.enqueue_socket_send(
                                    &client_connection.inflight_operation,
                                    server_connection.socket,
                                    client_connection.buffer_ptr[0..bytes_received],
                                    send_flags,
                                    no_timeout,
                                );
                            },
                            // NOTE: It is an error for the client control plane tcp socket to send us bytes.
                            // It should only call close(2) on its socket to signal EOF which gets handled in the (bytes_received == 0) branch.
                            .udp_associate => |*udp_associate_session| {
                                const client_udp_data_plane: *UdpConnection = &udp_associate_session.client_udp_data_plane;
                                const servers_udp_data_plane: *UdpConnection = &udp_associate_session.servers_udp_data_plane;
                                const client_tcp_control_plane: *Connection = &udp_associate_session.client_tcp_control_plane;

                                assert(connection == client_tcp_control_plane);
                                client_udp_data_plane.kind = .terminating_client;
                                servers_udp_data_plane.kind = .terminating_servers;
                                connection.state = .{ .terminating = .transferring };
                                self.enqueue_close(&connection.inflight_operation, connection.socket);
                            },
                        }
                    },

                    // As the name of the state implies, this connection should've *sent* not received.
                    .terminating_with_reply => unreachable,

                    // When terminating in a phase other than transferring, we don't issue a client tcp receive.
                    // When this state is set, either a send or close will be issued.
                    .terminating => unreachable,

                    // This state, along with terminating.transferring must've been handled earlier in the callback.
                    .terminated => unreachable,
                }
            } else {
                switch (connection.state) {
                    .auth_method_negotiation, .auth_sub_negotiation, .command_negotiation => {
                        assert(self.pending_clients.contains(connection.socket));
                        assert(!self.active_sessions.contains(connection.session_id));
                        const phase: ConnectionPhase = switch (connection.state) {
                            .auth_method_negotiation => .auth_method_negotiation,
                            .auth_sub_negotiation => .auth_sub_negotiation,
                            .command_negotiation => .command_negotiation,
                            else => unreachable,
                        };
                        connection.state = .{ .terminating = phase };
                        self.enqueue_connection_close(connection);
                    },

                    .transferring => {
                        const session: *Session = self.active_sessions.getPtr(connection.session_id).?;
                        session.assert_invariants();

                        switch (session.*) {
                            .connect => |*connect_session| {
                                const client_connection: *Connection = &connect_session.client_tcp_data_plane;
                                const server_connection: *Connection = &connect_session.server_tcp_data_plane;
                                assert(connection == client_connection);

                                assert(!self.pending_clients.contains(client_connection.socket));
                                assert(!self.pending_clients.contains(server_connection.socket));

                                client_connection.state = .{ .terminating = .transferring };
                                server_connection.state = .{ .terminating = .transferring };
                                self.enqueue_shutdown(
                                    &client_connection.inflight_operation,
                                    server_connection.socket,
                                );
                            },
                            // This is the happy path for terminating the udp_associate_session.
                            .udp_associate => |*udp_associate_session| {
                                const client_udp_data_plane: *UdpConnection = &udp_associate_session.client_udp_data_plane;
                                const servers_udp_data_plane: *UdpConnection = &udp_associate_session.servers_udp_data_plane;
                                const client_tcp_control_plane: *Connection = &udp_associate_session.client_tcp_control_plane;
                                assert(connection == client_tcp_control_plane);

                                client_udp_data_plane.kind = .terminating_client;
                                servers_udp_data_plane.kind = .terminating_servers;
                                connection.state = .{ .terminating = .transferring };
                                self.enqueue_close(
                                    &connection.inflight_operation,
                                    connection.socket,
                                );
                            },
                        }
                    },

                    // See the state switch in the (bytes_received > 0) branch for an explanation for why these are unreachable.
                    .terminating_with_reply => unreachable,
                    .terminating => unreachable,
                    .terminated => unreachable,
                }
            }
        } else |err| {
            switch (err) {
                error.AGAIN, error.BADF, error.INTR, error.INVAL => unreachable,
                error.NOTCONN, error.NOTSOCK, error.OPNOTSUPP, error.TIMEDOUT, error.IO => unreachable,

                error.NOBUFS, error.NOMEM => {
                    std.log.warn("client(ip={d}, port={d}, state={any}): no system resources when receiving data: {any}.", .{
                        connection.remote_ip_address(),
                        connection.port(),
                        connection.state,
                        err,
                    });
                    self.enqueue_socket_recv(
                        &connection.inflight_operation,
                        operation.recv.socket,
                        operation.recv.buffer,
                        operation.recv.flags,
                        if (operation.recv.timeout) |timeout| .{
                            .ts = timeout.ts,
                            .flags = timeout.flags,
                        } else null,
                    );
                },
                else => {
                    if (err == error.CONNRESET or err == error.CANCELED)
                        std.log.debug("client(ip={d}, port={d}, state={any}): receive error: {any}.", .{
                            connection.remote_ip_address(), connection.port(), connection.state, err,
                        })
                    else
                        std.log.warn("client(ip={d}, port={d}, state={any}): unexpected error when receiving data: {any}.", .{
                            connection.remote_ip_address(), connection.port(), connection.state, err,
                        });

                    if (self.active_sessions.getPtr(connection.session_id)) |session| {
                        session.assert_invariants();
                        switch (session.*) {
                            .connect => |*connect_session| {
                                const client_connection: *Connection = &connect_session.client_tcp_data_plane;
                                const server_connection: *Connection = &connect_session.server_tcp_data_plane;
                                assert(client_connection == connection);

                                assert(client_connection.state == .transferring);
                                assert(server_connection.state == .transferring);

                                assert(!self.pending_clients.contains(client_connection.socket));
                                assert(!self.pending_clients.contains(server_connection.socket));

                                client_connection.state = .{ .terminating = .transferring };
                                server_connection.state = .{ .terminating = .transferring };
                                self.enqueue_shutdown(&client_connection.inflight_operation, server_connection.socket);
                            },
                            .udp_associate => |*udp_associate_session| {
                                const client_udp_data_plane: *UdpConnection = &udp_associate_session.client_udp_data_plane;
                                const servers_udp_data_plane: *UdpConnection = &udp_associate_session.servers_udp_data_plane;
                                const client_tcp_control_plane: *Connection = &udp_associate_session.client_tcp_control_plane;
                                assert(connection == client_tcp_control_plane);

                                client_udp_data_plane.kind = .terminating_client;
                                servers_udp_data_plane.kind = .terminating_servers;
                                connection.state = .{ .terminating = .transferring };
                                self.enqueue_close(&connection.inflight_operation, connection.socket);
                            },
                        }
                    } else {
                        switch (connection.state) {
                            .auth_method_negotiation, .auth_sub_negotiation, .command_negotiation => {
                                const phase: ConnectionPhase = switch (connection.state) {
                                    .auth_method_negotiation => .auth_method_negotiation,
                                    .auth_sub_negotiation => .auth_sub_negotiation,
                                    .command_negotiation => .command_negotiation,
                                    else => unreachable,
                                };
                                connection.state = .{ .terminating = phase };
                                self.enqueue_connection_close(connection);
                            },

                            .transferring => unreachable,
                            .terminating_with_reply => unreachable,
                            .terminating => unreachable, // When terminating a phase other than .transferring, we don't receive anymore data.
                            .terminated => unreachable,
                        }
                    }
                },
            }
        }
    }

    pub fn handle_client_command_negotiation(self: *Socks5Proxy, connection: *Connection) void {
        assert(connection.kind == .client_tcp);
        assert(connection.state == .command_negotiation);
        assert(connection.state.command_negotiation > 0);

        // NOTE: We don't implement auth methods which require encapsulation of the command negotiation bytes.
        const command_negotiation_bytes = connection.buffer_ptr[0..connection.state.command_negotiation];
        std.log.debug("client(ip={d}, port={d}): command negotiation bytes: {any}", .{ connection.remote_ip_address(), connection.port(), command_negotiation_bytes });
        const command_request = parse_command_negotiation_request(command_negotiation_bytes) catch |err| {
            switch (err) {
                error.NotEnoughBytes => {
                    const command_negotiation_deadline_ns: u64 =
                        connection.established_at_ns + (constants.max_command_negotiation_deadline_sec * std.time.ns_per_s);

                    const recv_flags = 0;
                    self.enqueue_socket_recv(
                        &connection.inflight_operation,
                        connection.socket,
                        connection.buffer_ptr[connection.state.command_negotiation..],
                        recv_flags,
                        .{
                            .ts = .{
                                .sec = @intCast(command_negotiation_deadline_ns / std.time.ns_per_s),
                                .nsec = @intCast(command_negotiation_deadline_ns % std.time.ns_per_s),
                            },
                            .flags = linux.IORING_TIMEOUT_ABS | linux.IORING_TIMEOUT_BOOTTIME,
                        },
                    );
                },
                else => {
                    std.log.debug("client(ip={d}, port={d}): command negotiation error: {any}", .{
                        connection.remote_ip_address(),
                        connection.port(),
                        err,
                    });
                    connection.state = .{ .terminating = .command_negotiation };
                    self.enqueue_connection_close(connection);
                },
            }
            return;
        };

        if (self.validate_command_request(connection, command_request)) |err| {
            defer assert(connection.state == .terminating_with_reply);
            switch (err) {
                error.BindCommandNotSupported, error.ConnectCommandNotSupported, error.UdpAssociateCommandNotSupported => {
                    std.log.debug("client(ip={d}, port={d}): unsupported command: {any}.", .{
                        connection.remote_ip_address(),
                        connection.port(),
                        command_request.command,
                    });
                    self.enqueue_connection_reply_for_termination(connection, .command_not_supported);
                },
                error.AddressTypeNotSupported => {
                    std.log.debug("client(ip={d}, port={d}): unsupported address_type: {any}.", .{
                        connection.remote_ip_address(),
                        connection.port(),
                        command_request.address_type(),
                    });
                    self.enqueue_connection_reply_for_termination(connection, .address_type_not_supported);
                },
                error.ForbiddenDomainName => {
                    std.log.debug("client(ip={d}, port={d}): forbidden domain_name: `{s}`.", .{
                        connection.remote_ip_address(),
                        connection.port(),
                        command_request.destination_address.domain_name.fqdn,
                    });
                    self.enqueue_connection_reply_for_termination(connection, .ruleset_violation);
                },
                error.ForbiddenPort => {
                    std.log.debug("client(ip={d}, port={d}): forbidden port: {d}.", .{
                        connection.remote_ip_address(),
                        connection.port(),
                        command_request.destination_port(),
                    });
                    self.enqueue_connection_reply_for_termination(connection, .ruleset_violation);
                },
                error.Forbidden_IPV4_Address, error.Forbidden_IPV6_Address => {
                    std.log.debug("client(ip={d}, port={d}): forbidden destination address: {d}.", .{
                        connection.remote_ip_address(),
                        connection.port(),
                        command_request.destination_ip_address(),
                    });
                    self.enqueue_connection_reply_for_termination(connection, .ruleset_violation);
                },
                error.Invalid_UDP_Source => {
                    std.log.debug("client(ip={d}, port={d}): invalid dst.addr and/or dst.port for the udp association.", .{
                        connection.remote_ip_address(),
                        connection.port(),
                    });
                    self.enqueue_connection_reply_for_termination(connection, .ruleset_violation);
                },
            }
            return;
        }

        self.handle_client_command_request(connection, command_request);
    }

    pub fn handle_client_command_request(self: *Socks5Proxy, connection: *Connection, command_request: CommandRequest) void {
        assert(connection.kind == .client_tcp);
        assert(connection.state == .command_negotiation);

        // TODO: Implement DNS + check cache. If TTL expired, or no entry, then send a DNS query.
        assert(command_request.destination_address != .domain_name);
        // if (command_request.destination_address == .domain_name) {
        //     assert(command_request.command != .udp_associate);
        //     return;
        // }

        switch (command_request.command) {
            .udp_associate => {
                connection.negotiated_command = .udp_associate;
                // NOTE: We simply ignore the dst.addr/dst.port provided by the client for udp_associate.
                // assert(command_request.destination_port() == 0 and command_request.destination_ip_address() == 0);

                // NOTE: We do socket creation synchronously since it's fast enough.
                const udp_associate_sockets = create_sockets_for_udp_associate(&IP_Address{ .ip4 = self.config.ipv4_address }) catch |err| {
                    std.log.debug("client(ip={d}, port={d}): failed creating sockets for udp_associate: {any}.", .{
                        connection.remote_ip_address(), connection.port(), err,
                    });
                    // TODO: Reply should depend on err value.
                    self.enqueue_connection_reply_for_termination(connection, .socks_server_failure);
                    return;
                };

                // Copy the connection immediately, since it'll be overwritten
                // once removed from the pending clients hashmap.
                const client_tcp_connection = connection.*;
                const client_udp_connection = UdpConnection{
                    .kind = .{ .client = udp_associate_sockets.client_udp_socket_bind_port },
                    .socket = udp_associate_sockets.client_udp_socket,
                    .remote_address = null,

                    .buffer_ptr = self.buffer_pool.get_array_ptr_assume_capacity(),
                    .traffic_stats = .{},
                    .session_id = client_tcp_connection.session_id,

                    .inflight_operations_ref_count = 0,
                    .inflight_operations = self.inflight_operations_pool.get_chunk(),
                };
                const servers_udp_connection = UdpConnection{
                    .kind = .{ .servers = udp_associate_sockets.servers_udp_socket_bind_port },
                    .socket = udp_associate_sockets.servers_udp_socket,
                    .remote_address = null,

                    .buffer_ptr = self.buffer_pool.get_array_ptr_assume_capacity(),
                    .traffic_stats = .{},
                    .session_id = client_tcp_connection.session_id,

                    .inflight_operations_ref_count = 0,
                    .inflight_operations = self.inflight_operations_pool.get_chunk(),
                };
                assert(!self.active_sessions.contains(connection.session_id));

                // We copied this Connection up above, so it's safe to remove it here.
                const was_removed_from_pending = self.pending_clients.remove(connection.socket);
                assert(was_removed_from_pending);

                const activity_buffer = self.servers_activity_pool.get_chunk();
                assert(activity_buffer.len > 0);

                const servers_activity: std.ArrayListUnmanaged(ServerActivity) = .initBuffer(activity_buffer);
                self.active_sessions.putAssumeCapacity(
                    client_tcp_connection.session_id,
                    Session{
                        .udp_associate = .{
                            .servers_activity = servers_activity,
                            .client_udp_data_plane = client_udp_connection,
                            .servers_udp_data_plane = servers_udp_connection,
                            .client_tcp_control_plane = client_tcp_connection,
                        },
                    },
                );
                const session: *Session = self.active_sessions.getPtr(client_tcp_connection.session_id).?;
                session.assert_invariants();

                std.log.debug("udp_associate(id={d}, client_udp(socket={d}, local_port={d}), servers_udp(socket={d}, local_port={d}))", .{
                    session.id(),
                    udp_associate_sockets.client_udp_socket,
                    udp_associate_sockets.client_udp_socket_bind_port,

                    udp_associate_sockets.servers_udp_socket,
                    udp_associate_sockets.servers_udp_socket_bind_port,
                });

                const reply_size = serialize_udp_associate_success_reply(
                    session.udp_associate.client_tcp_control_plane.buffer_ptr[0..],
                    &IP_Address{ .ip4 = self.config.ipv4_address }, // TODO(IPv6): Once IPv6 is enabled on the client facing socket I need to refactor this.
                    udp_associate_sockets.client_udp_socket_bind_port,
                );
                assert(reply_size == command_negotiation_success_ipv4_reply_message_size or
                    reply_size == command_negotiation_success_ipv6_reply_message_size);

                session.udp_associate.client_tcp_control_plane.state = .{ .command_negotiation = 0 };
                const send_flags = 0;
                const no_timeout = null;
                self.enqueue_socket_send(
                    &session.udp_associate.client_tcp_control_plane.inflight_operation,
                    session.udp_associate.client_tcp_control_plane.socket,
                    session.udp_associate.client_tcp_control_plane.buffer_ptr[0..reply_size],
                    send_flags,
                    no_timeout,
                );
            },
            .connect => {
                connection.negotiated_command = .connect;
                assert(command_request.destination_port() > 0);
                const domain = command_request.address_family();
                const socket_type = linux.SOCK.STREAM;
                const protocol = linux.IPPROTO.TCP;
                self.enqueue_create_socket(
                    &connection.inflight_operation,
                    domain,
                    socket_type,
                    protocol,
                );
            },
            else => unreachable,
        }
    }

    const CommandValidationError = error{
        /// BIND will never be supported.
        BindCommandNotSupported,
        ConnectCommandNotSupported,
        UdpAssociateCommandNotSupported,

        AddressTypeNotSupported,

        ForbiddenDomainName,
        Forbidden_IPV4_Address,
        Forbidden_IPV6_Address,
        ForbiddenPort,

        // DST.ADDR and DST.PORT must be zero in the UDP Associate.
        Invalid_UDP_Source,
    };

    pub fn validate_command_request(self: *Socks5Proxy, connection: *Connection, command_request: CommandRequest) ?CommandValidationError {
        assert(connection.kind == .client_tcp);
        assert(command_request.command != .none); // Should've been parsed away.

        // NOTE: For now we reject all addresses of type domain name.
        // TODO: Add supported_address_types for the destination_address check below instead of a single check.
        if (command_request.destination_address == .domain_name) return error.AddressTypeNotSupported;

        const is_supported_command = std.mem.findScalar(Command, &available_commands, command_request.command) != null;
        if (!is_supported_command) {
            return switch (command_request.command) {
                .bind => error.BindCommandNotSupported,
                .connect => error.ConnectCommandNotSupported,
                .udp_associate => error.UdpAssociateCommandNotSupported,
                else => unreachable,
            };
        }

        if (command_request.command == .udp_associate) {
            if (command_request.destination_address == .domain_name)
                return error.AddressTypeNotSupported;
        }

        const is_forbidden_port = std.mem.findScalar(u16, self.config.forbidden_dst_ports, command_request.destination_port()) != null;
        if (is_forbidden_port) return error.ForbiddenPort;

        // TODO: validate which ipv4 / ipv6 is allowed (block loopback and private ip addresses as well as possible cloud metadata IPs).
        // TODO: after each DNS reply, rerun this section of the code on the ipv4/ipv6 addresses. (should be its own function tbh validate_ip(type, ip)).
        switch (command_request.destination_address) {
            .domain_name => |domain_info| {
                for (self.config.forbidden_dst_domain_names) |forbidden_domain_name| {
                    const is_forbidden = std.mem.eql(u8, domain_info.fqdn, forbidden_domain_name);
                    if (is_forbidden)
                        return error.ForbiddenDomainName;
                }
            },
            // NOTE: dst_addr here refers to the address that the client wants us to communicate with.
            // We have to ignore it.
            .posix_address => |*dst_addr| {
                switch (dst_addr.any.family) {
                    linux.AF.INET => {
                        const is_forbidden_address =
                            std.mem.findScalar(u32, self.config.forbidden_dst_ipv4_addresses, dst_addr.in.addr) != null;
                        if (is_forbidden_address)
                            return error.Forbidden_IPV4_Address;

                        if (command_request.command == .udp_associate) {
                            // NOTE: Don't bother with this. Ignore it and only use the IP that the client
                            // actually uses for the TCP connection to verify incoming UDP messages source against.
                            const is_valid_source_address = dst_addr.in.addr == 0 and dst_addr.in.port == 0;
                            if (!is_valid_source_address) {}
                        }
                    },
                    linux.AF.INET6 => {
                        const address = std.mem.readInt(u128, &dst_addr.in6.addr, .big);
                        const is_forbidden_address = std.mem.findScalar(u128, self.config.forbidden_dst_ipv6_addresses, address) != null;
                        if (is_forbidden_address)
                            return error.Forbidden_IPV6_Address;

                        if (command_request.command == .udp_associate) {
                            const is_valid_source_address = address == 0 and dst_addr.in6.port == 0;
                            if (!is_valid_source_address) {}
                        }
                    },
                    else => unreachable,
                }
            },
        }

        return null;
    }

    pub fn handle_client_credentials_sub_negotiation(self: *Socks5Proxy, connection: *Connection) void {
        assert(connection.kind == .client_tcp);
        assert(connection.state == .auth_sub_negotiation);
        assert(connection.state.auth_sub_negotiation > 0);

        const credentials_bytes = connection.buffer_ptr[0..connection.state.auth_sub_negotiation];
        const credentials = parse_and_validate_credentials_sub_negotiation_request(credentials_bytes) catch |err| {
            switch (err) {
                error.NotEnoughBytes => {
                    const auth_sub_negotiation_deadline_ns: u64 =
                        connection.established_at_ns + (constants.max_credentials_method_sub_negotiation_deadline_sec * std.time.ns_per_s);

                    const recv_flags = 0;
                    self.enqueue_socket_recv(
                        &connection.inflight_operation,
                        connection.socket,
                        connection.buffer_ptr[connection.state.auth_sub_negotiation..],
                        recv_flags,
                        .{
                            .ts = .{
                                .sec = @intCast(auth_sub_negotiation_deadline_ns / std.time.ns_per_s),
                                .nsec = @intCast(auth_sub_negotiation_deadline_ns % std.time.ns_per_s),
                            },
                            .flags = linux.IORING_TIMEOUT_ABS | linux.IORING_TIMEOUT_BOOTTIME,
                        },
                    );
                },
                else => {
                    std.log.debug("client(ip={d}, port={d}): credentials subnegotiation error: {any}", .{
                        connection.remote_ip_address(),
                        connection.port(),
                        err,
                    });
                    connection.state = .{ .terminating = .auth_sub_negotiation };
                    const send_flags = 0;
                    const no_timeout = null;
                    self.enqueue_socket_send(
                        &connection.inflight_operation,
                        connection.socket,
                        &credentials_sub_negotiation_failure_reply_message,
                        send_flags,
                        no_timeout,
                    );
                },
            }
            return;
        };
        assert(credentials.username.len > 0);
        assert(credentials.password.len > 0);

        // TODO(Credentials)
        unreachable;

        // Have a few threads which will do the CPU intensive hashing and notify the ring about the result.
        // SessionId -> Password_Hash.
    }

    pub fn handle_client_auth_method_negotiation(self: *Socks5Proxy, connection: *Connection) void {
        assert(connection.kind == .client_tcp);
        assert(connection.state == .auth_method_negotiation);
        assert(connection.state.auth_method_negotiation > 0);

        const method_negotiation_bytes = connection.buffer_ptr[0..connection.state.auth_method_negotiation];
        const client_methods: []const AuthMethod = parse_auth_method_negotiation_request(method_negotiation_bytes) catch |err| {
            switch (err) {
                error.NotEnoughBytes => {
                    const recv_flags = 0;
                    const auth_deadline_ns: u64 = connection.established_at_ns + (constants.max_auth_negotiation_deadline_sec * std.time.ns_per_s);
                    self.enqueue_socket_recv(
                        &connection.inflight_operation,
                        connection.socket,
                        connection.buffer_ptr[connection.state.auth_method_negotiation..],
                        recv_flags,
                        .{
                            .ts = .{
                                .sec = @intCast(auth_deadline_ns / std.time.ns_per_s),
                                .nsec = @intCast(auth_deadline_ns % std.time.ns_per_s),
                            },
                            .flags = linux.IORING_TIMEOUT_ABS | linux.IORING_TIMEOUT_BOOTTIME,
                        },
                    );
                },
                else => {
                    std.log.debug("client(ip={d}, port={d}): auth negotiation error: {any}.", .{ connection.remote_ip_address(), connection.port(), err });
                    connection.state = .{ .terminating = .auth_method_negotiation };
                    self.enqueue_connection_close(connection);
                },
            }
            return;
        };
        assert(client_methods.len > 0);
        // std.log.debug("client(ip={d}, port={d}): sent methods: {any}.", .{ connection.remote_ip_address(), connection.port(), client_methods });

        const available_method: ?AuthMethod = auth_method: for (available_auth_methods) |auth_method| {
            const method_is_available =
                std.mem.findScalar(AuthMethod, client_methods, auth_method) != null;

            if (method_is_available) break :auth_method auth_method;
        } else null;

        if (available_method) |auth_method| {
            self.handle_client_auth_method(connection, auth_method);
        } else {
            self.handle_client_auth_method(connection, .unacceptable);
        }
    }

    pub fn handle_client_auth_method(self: *Socks5Proxy, connection: *Connection, auth_method: AuthMethod) void {
        assert(connection.kind == .client_tcp);
        assert(connection.state == .auth_method_negotiation);
        assert(connection.state.auth_method_negotiation > 0);
        defer assert(connection.state.auth_method_negotiation == 0 or
            (connection.state == .terminating and connection.state.terminating == .auth_method_negotiation));

        const auth_negotiation_reply: []const u8 = switch (auth_method) {
            .none => &accepted_none_method_reply_message,
            .credentials => &accepted_credentials_method_reply_message,
            .unacceptable => &unacceptable_auth_method_reply_message,

            // We should not reach this branch as we've already checked the available_methods before calling this function.
            else => unreachable,
        };

        std.log.debug("client(ip={d}, port={d}): sending auth_method: {any}", .{ connection.remote_ip_address(), connection.port(), auth_method });

        if (auth_method != .unacceptable) {
            connection.negotiated_auth_method = auth_method;
            // Although we could now use the state to track the amount of bytes sent in the reply to deal with TCP short writes.
            // we simply close the connection after any amount of reply bytes are sent, as it is unlikely for a TCP short write to occur.
            connection.state = .{ .auth_method_negotiation = 0 };
        } else {
            // TODO: We must match this state in the handle_client_tcp_send and tear down connection.
            connection.state = .{ .terminating = .auth_method_negotiation };
        }

        const send_flags = 0;
        const no_timeout = null;
        self.enqueue_socket_send(
            &connection.inflight_operation,
            connection.socket,
            auth_negotiation_reply,
            send_flags,
            no_timeout,
        );
    }

    pub fn handle_accept(self: *Socks5Proxy, completion: *const linux.io_uring_cqe) void {
        const operation: *Operation = @ptrFromInt(completion.user_data);
        assert(operation.* == .accept);
        assert(operation.accept.socket == self.server_socket);

        // We only accept on ipv4 addresses for now.
        // Change this once we allow accepting ipv6 tcp connections.
        assert(operation.accept.address_size == @sizeOf(linux.sockaddr.in));

        const result: OsError!linux.fd_t = if (completion.res < 0)
            io_utils.io_uring_error(completion.res)
        else
            @intCast(completion.res);

        if (result) |client_socket| {
            const clients_count = self.active_sessions.count() + self.pending_clients.count();
            assert(clients_count <= self.config.max_clients_count);

            if (clients_count < self.config.max_clients_count) {
                self.handle_new_client(client_socket, operation.accept.address);
                self.enqueue_accept_clients();
            } else {
                std.log.debug("proxy is at maximum capacity. can't accept any more clients.", .{});
                self.enqueue_close(&self.accept_operation, client_socket);
            }
        } else |err| {
            switch (err) {
                error.CANCELED, error.PROTO => unreachable,
                error.AGAIN, error.BADF => unreachable,
                error.FAULT, error.NOTSOCK => unreachable,
                error.INTR, error.OPNOTSUPP => unreachable,
                error.INVAL, error.PERM => unreachable,

                error.MFILE, error.NFILE, error.NOBUFS, error.NOMEM => {
                    std.log.warn("accept: lack of system resources when accepting new clients: {any}.", .{err});
                    self.enqueue_accept_clients();
                },
                // TODO: See if defer_accept mitigates this.
                error.CONNABORTED => {
                    std.log.debug("accept: client connection aborted before it finished the tcp handshake.", .{});
                    self.enqueue_accept_clients();
                },
                else => {
                    std.log.err("accept: unexpected error when accepting new clients: {any}. " ++
                        "please handle it as new clients won't be accepted after this.", .{err});
                    // TODO: Restart the listener.
                    // The reason I don't retry the syscall here is that the error could truly be
                    // permanent, and more accept syscalls will simply cause more logs to be generated.
                },
            }
        }
    }

    pub fn handle_read_signalfd(self: *Socks5Proxy, completion: *const linux.io_uring_cqe) bool {
        const operation: *Operation = @ptrFromInt(completion.user_data);
        assert(operation.* == .read_signalfd);
        assert(operation.read_signalfd.fd > 2);

        const result: OsError!usize = if (completion.res < 0)
            io_utils.io_uring_error(completion.res)
        else
            @intCast(completion.res);

        // TODO: Implement graceful termination and config reloading.
        // TODO: Should the signal be the last thing to be processed?
        if (result) |bytes_read| {
            assert(@sizeOf(linux.signalfd_siginfo) == bytes_read);
            const signal: linux.SIG = @enumFromInt(operation.read_signalfd.siginfo.signo);
            switch (signal) {
                linux.SIG.INT, linux.SIG.TERM => {
                    std.log.warn("signalfd: received {any}.", .{signal});
                    return true;
                },
                linux.SIG.HUP => {
                    std.log.warn("signalfd: received SIGHUP.", .{});
                    // TODO: add handler.
                    return false;
                },
                else => {
                    std.log.warn("signalfd: add handler for signal: {any}.", .{signal});
                    return false;
                },
            }
        } else |err| {
            switch (err) {
                error.BADF => {
                    // Maybe this should be a call to std.debug.panic ?
                    std.log.warn("signalfd: file descriptor was closed.", .{});
                    return true;
                },
                else => {
                    // TODO: Explore what other errors might show up.
                    std.log.err("signalfd: caught an unknown error: {any}", .{err});
                },
            }
        }
        self.enqueue_read_signalfd();
        return false;
    }

    pub fn handle_log_state(self: *Socks5Proxy, completion: *const linux.io_uring_cqe) void {
        const operation: *Operation = @ptrFromInt(completion.user_data);
        assert(operation.* == .log_state);

        // Timer always fires.
        assert(completion.res != 0);
        const err: OsError = io_utils.io_uring_error(completion.res);

        switch (err) {
            error.FAULT, error.INVAL => unreachable,
            error.CANCELED => unreachable, // We don't except to run this handler after canceling the timeout operation.

            error.TIME => {
                const clients_count = self.active_sessions.count() + self.pending_clients.count();
                // TODO: Add more detailed logging.
                std.log.warn("proxy_state={any}", .{ .{ .clients_count = clients_count } });
            },
            else => {
                std.log.err("log_state: failure reason: {any}", .{err});
                self.enqueue_log_proxy_state();
            },
        }
    }

    pub fn handle_cancel_fd(self: *Socks5Proxy, completion: *const linux.io_uring_cqe) void {
        const operation: *Operation = @ptrFromInt(completion.user_data);
        assert(operation.* == .cancel_fd);
        assert(operation.cancel_fd.fd >= 0);

        const connection: *Connection = @alignCast(@fieldParentPtr("inflight_operation", operation));
        assert(connection.kind == .client_tcp);
        maybe(self.pending_clients.contains(connection.socket));

        var session: *Session = self.active_sessions.getPtr(connection.session_id).?;
        assert(session.* == .udp_associate);
        session.assert_invariants();

        var udp_associate_session = &session.udp_associate;
        const client_tcp_connection: *const Connection = &udp_associate_session.client_tcp_control_plane;
        assert(connection == client_tcp_connection);

        const client_udp_connection: *const UdpConnection = &udp_associate_session.client_udp_data_plane;
        const servers_udp_connection: *const UdpConnection = &udp_associate_session.servers_udp_data_plane;
        assert(client_udp_connection.kind == .terminating_client);
        assert(servers_udp_connection.kind == .terminating_servers);

        const is_first_cancel = client_udp_connection.socket == operation.cancel_fd.fd;
        if (is_first_cancel) {
            self.enqueue_cancel_fd(&connection.inflight_operation, servers_udp_connection.socket, linux.IORING_ASYNC_CANCEL_ALL);
        } else {
            assert(servers_udp_connection.socket == operation.cancel_fd.fd);

            // NOTE: It's entirely possible that a sendmsg/recvmsg CQE is posted before its operation gets canceled.
            // So we can't immediately submit close on the fd without first checking that all inflight sendmsg/recvmsg
            // operating on the socket file descriptor are done with it using the reference count.
            const is_last_cqe =
                client_udp_connection.inflight_operations_ref_count == 0 and
                servers_udp_connection.inflight_operations_ref_count == 0;

            if (is_last_cqe) {
                self.enqueue_close(&connection.inflight_operation, client_udp_connection.socket);
            } else {
                // This is supposed to signal to the sendmsg/recvmsg CQEs that the last cancel has ran, and so the
                // last sendmsg/recvmsg callback has the responsibility of closing the sockets.
                connection.inflight_operation = .{ .nop = {} };
            }
        }
    }

    pub fn handle_new_client(self: *Socks5Proxy, client_socket: linux.fd_t, remote_address: PosixAddress) void {
        assert(client_socket > 2);
        const established_at_ns = self.time.monotonic_clock();

        const enable_keep_alive: c_int = 1;
        net.setsockopt(client_socket, linux.SOL.SOCKET, linux.SO.KEEPALIVE, &std.mem.toBytes(enable_keep_alive)) catch |err| {
            std.log.debug("handle_new_client: failed setting keep_alive on socket {d} due to reason: {any}", .{ client_socket, err });
            net.close_socket(client_socket);
            return;
        };

        const session_id: SessionId = self.next_session_id();
        assert(!self.pending_clients.contains(client_socket));
        assert(!self.active_sessions.contains(session_id));
        defer assert(self.pending_clients.contains(client_socket));

        const buffer_ptr = self.buffer_pool.get_array_ptr_assume_capacity();
        const client_connection = Connection{
            .kind = .client_tcp,
            .negotiated_auth_method = .none,
            .negotiated_command = .none,
            .socket = client_socket,
            .buffer_ptr = buffer_ptr,
            .established_at_ns = established_at_ns,
            .traffic_stats = .{},
            .session_id = session_id,
            .state = .{ .auth_method_negotiation = 0 },
            .remote_address = remote_address,
            .inflight_operation = undefined,
        };
        self.pending_clients.putAssumeCapacity(client_socket, client_connection);

        std.log.debug("client(ip={d}, port={d}, socket={d}, session_id={d}): was established_at: {d}", .{
            client_connection.remote_ip_address(), client_connection.port(), client_connection.socket, session_id, established_at_ns,
        });

        if (is_debug_mode) {
            if (net.get_socket_type(client_socket)) |socket_type| {
                assert(socket_type == linux.SOCK.STREAM);
            } else |err| {
                std.log.err("client(ip={d}, port={d}): session_id={d} encountered an error while getting socket_type: {any}.", .{
                    client_connection.remote_ip_address(),
                    client_connection.port(),
                    session_id,
                    err,
                });
                switch (err) {
                    error.FAULT, error.BADF, error.INVAL, error.NOPROTOOPT, error.NOTSOCK => unreachable,
                    else => {}, // NOTE: We don't exit here since this could be a benign error such as EACCES / ENOBUFS.
                }
            }
        }

        const client_connection_ptr: *Connection = self.pending_clients.getPtr(client_socket).?;
        const auth_deadline_ns: u64 = established_at_ns + (constants.max_auth_negotiation_deadline_sec * std.time.ns_per_s);
        self.enqueue_connection_recv(
            client_connection_ptr,
            .{
                .ts = .{
                    .sec = @intCast(auth_deadline_ns / std.time.ns_per_s),
                    .nsec = @intCast(auth_deadline_ns % std.time.ns_per_s),
                },
                .flags = linux.IORING_TIMEOUT_ABS | linux.IORING_TIMEOUT_BOOTTIME,
            },
        );
    }

    pub fn start_proxying(self: *Socks5Proxy, session: *Session) void {
        switch (session.*) {
            .udp_associate => |*udp_associate_session| {
                assert(constants.total_buffer_size % self.config.max_udp_destinations == 0);
                const buffer_size: usize = constants.total_buffer_size / self.config.max_udp_destinations;

                assert(constants.maximum_udp_message_header_size <= buffer_size);
                assert(udp_associate_session.client_tcp_control_plane.state == .transferring);

                {
                    const client_tcp_connection: *Connection = &udp_associate_session.client_tcp_control_plane;
                    const recv_flags = 0;
                    const no_timeout = null;
                    self.enqueue_socket_recv(
                        &client_tcp_connection.inflight_operation,
                        client_tcp_connection.socket,
                        client_tcp_connection.buffer_ptr[0..],
                        recv_flags,
                        no_timeout,
                    );
                }

                {
                    const client_udp_connection: *UdpConnection = &udp_associate_session.client_udp_data_plane;
                    assert(client_udp_connection.inflight_operations_ref_count == 0);
                    assert(client_udp_connection.inflight_operations.len == self.config.max_udp_destinations);
                    assert(client_udp_connection.kind == .client);
                    assert(client_udp_connection.kind.client > 0);

                    client_udp_connection.inflight_operations_ref_count = self.config.max_udp_destinations;
                    for (0..client_udp_connection.inflight_operations.len) |operation_index| {
                        const buffer_pos = operation_index * buffer_size;
                        const recvmsg_flags = 0;
                        self.enqueue_recvmsg(
                            &client_udp_connection.inflight_operations[operation_index],
                            &client_udp_connection.socket,
                            client_udp_connection.buffer_ptr[buffer_pos .. buffer_pos + buffer_size],
                            recvmsg_flags,
                        );
                    }
                    std.log.debug("client_udp_connection(socket={d}, session_id={d}, local_port={d}): submitted recvmsg.", .{
                        client_udp_connection.socket, client_udp_connection.session_id, client_udp_connection.kind.client,
                    });
                }

                // NOTE: If the client hasn't sent its first UDP packet, then there are no server messages
                // which we would allow through since the activity lists would be empty. It might be tempting
                // to avoid submitting these receives, but that is going to force me to do a check within
                // every recvmsg handler to know if I should start the receives or not. I prefer to simply
                // read and drop messages when they are not allowed to go through from the get go. This problem
                // could've been avoided if I stored more information in the operation (like callbacks), which
                // would've allowed me to execute specific callbacks depending on the current state instead
                // of a single callback which matches on the state in a switch.
                {
                    const servers_udp_connection: *UdpConnection = &udp_associate_session.servers_udp_data_plane;
                    assert(servers_udp_connection.inflight_operations_ref_count == 0);
                    assert(servers_udp_connection.inflight_operations.len == self.config.max_udp_destinations);
                    assert(servers_udp_connection.kind == .servers);
                    assert(servers_udp_connection.kind.servers > 0);

                    servers_udp_connection.inflight_operations_ref_count = self.config.max_udp_destinations;
                    for (0..servers_udp_connection.inflight_operations.len) |operation_index| {
                        const buffer_pos: usize = operation_index * buffer_size;
                        const recvmsg_flags = 0;
                        self.enqueue_servers_recvmsg(
                            &servers_udp_connection.inflight_operations[operation_index],
                            &servers_udp_connection.socket,
                            servers_udp_connection.buffer_ptr[buffer_pos .. buffer_pos + buffer_size],
                            recvmsg_flags,
                        );
                    }
                    std.log.debug("servers_udp_connection(socket={d}, session_id={d}, local_port={d}): submitted recvmsg.", .{
                        servers_udp_connection.socket, servers_udp_connection.session_id, servers_udp_connection.kind.servers,
                    });
                }
            },
            .connect => |*connect_session| {
                const server_connection: *Connection = &connect_session.server_tcp_data_plane;
                const client_connection: *Connection = &connect_session.client_tcp_data_plane;
                assert(server_connection.session_id == client_connection.session_id);

                assert(server_connection.socket > 2);
                assert(client_connection.socket > 2);

                assert(client_connection.socket != server_connection.socket);

                assert(server_connection.state == .transferring);
                assert(client_connection.state == .transferring);

                assert(server_connection.negotiated_command != .none);
                assert(client_connection.negotiated_command != .none);

                assert(!self.pending_clients.contains(server_connection.socket));
                assert(!self.pending_clients.contains(client_connection.socket));

                const recv_flags = 0;
                const no_timeout = null;
                self.enqueue_socket_recv(
                    &server_connection.inflight_operation,
                    server_connection.socket,
                    server_connection.buffer_ptr,
                    recv_flags,
                    no_timeout,
                );
                self.enqueue_socket_recv(
                    &client_connection.inflight_operation,
                    client_connection.socket,
                    client_connection.buffer_ptr,
                    recv_flags,
                    no_timeout,
                );
            },
        }
    }

    pub fn stop_proxying(self: *Socks5Proxy, session: *Session) void {
        switch (session.*) {
            .connect => |*connect_session| {
                const client_connection: *Connection = &connect_session.client_tcp_data_plane;
                const server_connection: *Connection = &connect_session.server_tcp_data_plane;

                // Already checked in the session.id() up above.
                // assert(client_connection.session_id == server_connection.session_id);

                assert(client_connection.state == .terminated);
                assert(server_connection.state == .terminated);

                assert(client_connection.socket != server_connection.socket);

                self.buffer_pool.put(client_connection.buffer_ptr);
                self.buffer_pool.put(server_connection.buffer_ptr);

                std.log.info("terminated: connect_session(id={d}, client(ip={d}, port={d}), server(ip={d}, port={d})).", .{
                    session.id(),
                    client_connection.remote_ip_address(),
                    client_connection.port(),
                    server_connection.remote_ip_address(),
                    server_connection.port(),
                });
                const session_was_removed = self.active_sessions.remove(client_connection.session_id);
                assert(session_was_removed);
            },
            // TODO: Review the udp associate session shutdown process.
            .udp_associate => |*udp_associate_session| {
                const client_tcp_connection: *const Connection = &udp_associate_session.client_tcp_control_plane;
                const client_udp_connection: *const UdpConnection = &udp_associate_session.client_udp_data_plane;
                const servers_udp_connection: *const UdpConnection = &udp_associate_session.servers_udp_data_plane;

                assert(client_tcp_connection.state == .terminating);
                assert(client_udp_connection.kind == .terminating_client);
                assert(servers_udp_connection.kind == .terminating_servers);

                assert(client_tcp_connection.inflight_operation == .close);
                assert(client_udp_connection.inflight_operations_ref_count == 0);
                assert(servers_udp_connection.inflight_operations_ref_count == 0);
                self.buffer_pool.put(client_tcp_connection.buffer_ptr);
                self.buffer_pool.put(client_udp_connection.buffer_ptr);
                self.buffer_pool.put(servers_udp_connection.buffer_ptr);
                self.inflight_operations_pool.put_chunk(client_udp_connection.inflight_operations);
                self.inflight_operations_pool.put_chunk(servers_udp_connection.inflight_operations);
                self.servers_activity_pool.put_chunk(udp_associate_session.servers_activity.allocatedSlice());

                // TODO: log stats after implementing them.
                std.log.info("terminated: udp_associate_session(id={d}).", .{session.id()});
                const session_was_removed = self.active_sessions.remove(client_tcp_connection.session_id);
                assert(session_was_removed);
            },
        }
    }

    // This can be useful when retrying an operation when hitting a transient error (ENOMEM / ENOBUFS).
    // pub fn enqueue_operation(self: *Socks5Proxy, operation: *Operation) void

    pub fn enqueue_connect(
        self: *Socks5Proxy,
        operation: *Operation,
        socket: linux.fd_t,
        remote_address: PosixAddress,
        timeout: struct { ts: linux.kernel_timespec, flags: u32 },
    ) void {
        assert(socket > 2);
        assert(remote_address.any.family == linux.AF.INET or
            remote_address.any.family == linux.AF.INET6);

        assert(timeout.ts.sec > 0 or timeout.ts.nsec > 0);
        if (is_debug_mode) {
            // TODO: Assert not a forbidden remote_address. That is, it should've been filtered in the request parsing.
        }
        operation.* = .{
            .connect = .{
                .socket = socket,
                .address = remote_address,
                .timeout = .{
                    .ts = .{
                        .sec = timeout.ts.sec,
                        .nsec = timeout.ts.nsec,
                    },
                    .flags = timeout.flags,
                },
            },
        };

        if (self.sq_space_left() < 2)
            _ = self.submit_all_no_wait() catch unreachable;

        const user_data: u64 = @intFromPtr(operation);
        var connect_sqe = self.io_ring.connect(
            user_data,
            operation.connect.socket,
            &operation.connect.address.any,
            net.address_size_from_posix_address(&operation.connect.address),
        ) catch unreachable;
        connect_sqe.flags = linux.IOSQE_IO_LINK;

        var link_timeout_sqe = self.io_ring.link_timeout(
            user_data,
            &operation.connect.timeout.ts,
            operation.connect.timeout.flags,
        ) catch unreachable;
        link_timeout_sqe.flags |= linux.IOSQE_CQE_SKIP_SUCCESS;
    }

    pub fn enqueue_sendmsg_to_client(
        self: *Socks5Proxy, operation: *Operation, socket: *linux.fd_t, buffers: [2][]u8, flags: u32, destination_address: PosixAddress,
    ) void {
        assert(
            buffers[0].len == constants.maximum_udp_message_header_size or
                buffers[0].len == constants.minimum_udp_message_header_size,
        );
        maybe(buffers[1].len == 0);
        self.enqueue_sendmsg(operation, socket, buffers, flags, destination_address);
    }

    pub fn enqueue_sendmsg(
        self: *Socks5Proxy, operation: *Operation, socket: *linux.fd_t, buffers: [2][]u8, flags: u32, destination_address: PosixAddress,
    ) void {
        assert(socket.* > 2);
        operation.* = .{
            .sendmsg = .{
                .socket = socket,
                .flags = flags | linux.MSG.NOSIGNAL,
                .iov = [2]posix.iovec{
                    .{ .base = buffers[0].ptr, .len = buffers[0].len },
                    .{ .base = buffers[1].ptr, .len = buffers[1].len },
                },
                .msghdr = undefined,
                .destination_address = destination_address,
            },
        };
        operation.sendmsg.msghdr = .{
            .name = &operation.sendmsg.destination_address.any,
            .namelen = net.posix_address_size(&destination_address),

            .iov = @ptrCast(&operation.sendmsg.iov),
            .iovlen = 2,

            .control = null,
            .controllen = 0,

            .flags = 0,
        };

        const user_data: u64 = @intFromPtr(operation);
        _ = self.io_ring.sendmsg(user_data, socket.*, &operation.sendmsg.msghdr, operation.sendmsg.flags) catch {
            warn_submission_queue_full(.sendmsg);
            _ = self.submit_all_no_wait() catch unreachable;
            _ = self.io_ring.sendmsg(user_data, socket.*, &operation.sendmsg.msghdr, operation.sendmsg.flags) catch unreachable;
        };
    }

    pub fn enqueue_sendmsg_with_src(
        self: *Socks5Proxy,
        operation: *Operation,
        socket: *linux.fd_t,
        buffer: []const u8,
        flags: u32,
        source_address: PosixAddress,
        destination_address: PosixAddress,
    ) void {
        assert(socket.* > 2);
        maybe(buffer.len == 0); // Totally legit for UDP.
        operation.* = .{
            .sendmsg_with_src = .{
                .socket = socket,
                .flags = flags | linux.MSG.NOSIGNAL,
                .iovec = .{ .base = buffer.ptr, .len = buffer.len },
                .msghdr = undefined,
                .cmsg_buffer = @splat(0),
                .source_address = source_address,
                .destination_address = destination_address,
            },
        };
        const cmsg_buffer = &operation.sendmsg_with_src.cmsg_buffer;
        const cmsg_header: *linux.cmsghdr = @ptrCast(cmsg_buffer);
        cmsg_header.* = switch (source_address.any.family) {
            linux.AF.INET => .{
                .len = net.cmsg.len(@sizeOf(linux.in_pktinfo)),
                .level = linux.SOL.IP,
                .type = linux.IP.PKTINFO,
            },
            linux.AF.INET6 => .{
                .len = net.cmsg.len(@sizeOf(linux.in6_pktinfo)),
                .level = linux.SOL.IPV6,
                .type = linux.IPV6.PKTINFO,
            },
            else => unreachable,
        };

        // NOTE: Header should have a valid value before calling cmsg.data on the cmsg_header.
        const cmsg_data_section: []u8 align(net.cmsg_align) = net.cmsg.data(cmsg_header);
        assert(@sizeOf(linux.in6_pktinfo) <= cmsg_data_section.len);

        switch (source_address.any.family) {
            linux.AF.INET => {
                const pktinfo_bytes = std.mem.toBytes(linux.in_pktinfo{
                    .ifindex = 0,
                    .addr = undefined,
                    .spec_dst = source_address.in.addr,
                });
                @memcpy(cmsg_data_section[0..@sizeOf(linux.in_pktinfo)], &pktinfo_bytes);
            },
            linux.AF.INET6 => {
                const pktinfo_bytes = std.mem.toBytes(linux.in6_pktinfo{ .ifindex = 0, .addr = source_address.in6.addr });
                @memcpy(cmsg_data_section[0..@sizeOf(linux.in6_pktinfo)], &pktinfo_bytes);
            },
            else => unreachable,
        }

        const controllen = switch (source_address.any.family) {
            linux.AF.INET => net.cmsg.len(@sizeOf(linux.in_pktinfo)),
            linux.AF.INET6 => net.cmsg.len(@sizeOf(linux.in6_pktinfo)),
            else => unreachable,
        };

        const msghdr = &operation.sendmsg_with_src.msghdr;
        msghdr.* = linux.msghdr_const{
            .name = &operation.sendmsg_with_src.destination_address.any,
            .namelen = net.posix_address_size(&operation.sendmsg_with_src.destination_address),

            .iov = @ptrCast(&operation.sendmsg_with_src.iovec),
            .iovlen = 1,

            .control = @as(*anyopaque, cmsg_buffer),
            .controllen = controllen,

            .flags = 0, // Unused for sendmsg.
        };

        const user_data: u64 = @intFromPtr(operation);
        _ = self.io_ring.sendmsg(user_data, socket.*, msghdr, operation.sendmsg_with_src.flags) catch {
            warn_submission_queue_full(.sendmsg_with_src);
            _ = self.submit_all_no_wait() catch unreachable;
            _ = self.io_ring.sendmsg(user_data, socket.*, msghdr, operation.sendmsg_with_src.flags) catch unreachable;
        };
    }

    pub fn enqueue_servers_recvmsg(self: *Socks5Proxy, operation: *Operation, socket: *linux.fd_t, buffer: []u8, flags: u32) void {
        // TODO: Validate in ProxyConfig.
        assert(constants.total_buffer_size % self.config.max_udp_destinations == 0);

        const buffer_size: usize = constants.total_buffer_size / self.config.max_udp_destinations;
        assert(buffer.len == buffer_size);
        assert(buffer.len >= constants.maximum_udp_message_header_size);

        // NOTE: We reserve the first `maximum_udp_message_header_size` bytes to allow us to write
        // the header into once we receive a message from a server. I use the maximum possible header
        // size to allow for both ipv4 and ipv6 traffic (using the IPV6_ONLY socket option).
        const buffer_no_header: []u8 = buffer[constants.maximum_udp_message_header_size..];
        self.enqueue_recvmsg(operation, socket, buffer_no_header, flags);
    }

    pub fn enqueue_recvmsg(self: *Socks5Proxy, operation: *Operation, socket: *linux.fd_t, buffer: []u8, flags: u32) void {
        assert(socket.* > 2);
        assert(buffer.len > 0);
        operation.* = .{ .recvmsg = .{
            .socket = socket,
            .buffer = buffer,
            .flags = flags,
            .remote_address = undefined,
            .iovec = .{ .base = buffer.ptr, .len = buffer.len },
            .msghdr = undefined,
        } };

        const msghdr: *linux.msghdr = &operation.recvmsg.msghdr;
        msghdr.* = .{
            .name = &operation.recvmsg.remote_address.any,
            .namelen = @sizeOf(linux.sockaddr.in6),

            .iov = @ptrCast(&operation.recvmsg.iovec),
            .iovlen = 1,

            .control = null,
            .controllen = 0,

            .flags = 0,
        };
        const user_data: u64 = @intFromPtr(operation);
        _ = self.io_ring.recvmsg(user_data, socket.*, msghdr, flags) catch {
            warn_submission_queue_full(.recvmsg);
            _ = self.submit_all_no_wait() catch unreachable;
            _ = self.io_ring.recvmsg(user_data, socket.*, msghdr, flags) catch unreachable;
        };
    }

    pub fn enqueue_shutdown(self: *Socks5Proxy, operation: *Operation, socket: linux.fd_t) void {
        assert(socket > 2);
        operation.* = .{
            .shutdown = .{
                .socket = socket,
            },
        };
        const how: u32 = linux.SHUT.RDWR;
        const user_data: u64 = @intFromPtr(operation);
        _ = self.io_ring.shutdown(user_data, socket, how) catch {
            warn_submission_queue_full(.shutdown);
            _ = self.submit_all_no_wait() catch unreachable;
            _ = self.io_ring.shutdown(user_data, socket, how) catch unreachable;
        };
    }

    pub fn enqueue_cancel_fd(self: *Socks5Proxy, operation: *Operation, fd: linux.fd_t, flags: u32) void {
        assert(fd >= 0);
        operation.* = .{ .cancel_fd = .{ .fd = fd, .flags = flags } };

        const user_data: u64 = @intFromPtr(operation);
        var cancel_sqe = self.io_ring.get_sqe() catch |err| switch (err) {
            error.SubmissionQueueFull => sqe: {
                warn_submission_queue_full(.cancel_fd);
                _ = self.submit_all_no_wait() catch unreachable;
                break :sqe self.io_ring.get_sqe() catch unreachable;
            },
            else => unreachable,
        };
        cancel_sqe.prep_cancel_fd(fd, flags);
        cancel_sqe.user_data = user_data;
    }

    /// Difficult to do this properly, there's many issues with this and things to figure out:
    /// Can this cancel a close(2) / shutdown(2) operation ? Does it matter if we're shutting down anyway?
    /// If we encounter a SIGTERM/SIGINT in the middle of the CQEs array, do we ignore the later CQEs ?
    pub fn enqueue_cancel_all_requests(self: *Socks5Proxy) void {
        assert(self.proxy_termination_operation == .nop);

        // NOTE: We should not execute callbacks (in handle_cqes) once we issue a cancel_all_requests.
        // The CQE processing loop (where this function gets called) must be stopped and the proxy shut down right after cancel_all_requests.
        self.proxy_termination_operation = .{ .cancel_all_requests = {} };

        // Can be any value since we're targetting any inflight operation.
        const cancel_user_data: u64 = @intFromPtr("@");
        const user_data: u64 = @intFromPtr(&self.proxy_termination_operation);
        const cancel_flags: u32 = linux.IORING_ASYNC_CANCEL_ANY;
        _ = self.io_ring.cancel(user_data, cancel_user_data, cancel_flags) catch {
            _ = self.submit_all_no_wait() catch unreachable;
            _ = self.io_ring.cancel(user_data, cancel_user_data, cancel_flags) catch unreachable;
        };
    }

    pub fn enqueue_create_socket(self: *Socks5Proxy, operation: *Operation, domain: u32, socket_type: u32, protocol: u32) void {
        assert(domain == linux.AF.INET or domain == linux.AF.INET6);
        assert(protocol == linux.IPPROTO.TCP or protocol == linux.IPPROTO.UDP or protocol == 0);
        assert(socket_type == linux.SOCK.STREAM or socket_type == linux.SOCK.DGRAM);

        operation.* = .{
            .create_socket = .{
                .domain = domain,
                .socket_type = socket_type,
                .protocol = protocol,
            },
        };
        const socket_flags = 0;
        const user_data: u64 = @intFromPtr(operation);
        _ = self.io_ring.socket(user_data, domain, socket_type, protocol, socket_flags) catch {
            warn_submission_queue_full(.create_socket);
            _ = self.submit_all_no_wait() catch unreachable;
            _ = self.io_ring.socket(user_data, domain, socket_type, protocol, socket_flags) catch unreachable;
        };
    }

    /// Used for replying during the command negotiation phase.
    pub fn enqueue_connection_reply_for_termination(self: *Socks5Proxy, connection: *Connection, reply: Reply) void {
        std.log.debug("connection(socket={d}, session_id={d}): terminating due to: {any}", .{ connection.socket, connection.session_id, reply });
        assert(reply != .success);
        assert(connection.kind == .client_tcp);
        assert(connection.state == .command_negotiation);
        defer assert(connection.state != .command_negotiation);

        const reply_index: usize = @intFromEnum(reply);
        assert(reply_index < failure_replies.len);
        const reply_bytes: []const u8 = &failure_replies[reply_index];

        connection.state = .{ .terminating_with_reply = reply };
        switch (connection.negotiated_auth_method) {
            .none, .credentials => {
                const send_flags = 0;
                // https://datatracker.ietf.org/doc/html/rfc1928:
                // When a reply (REP value other than X'00') indicates a failure, the
                // SOCKS server MUST terminate the TCP connection shortly after sending
                // the reply. This must be no more than 10 seconds after detecting the
                // condition that caused a failure.
                const failure_reply_deadline_ns = self.time.monotonic_clock() + (10 * std.time.ns_per_s);
                self.enqueue_socket_send(
                    &connection.inflight_operation,
                    connection.socket,
                    reply_bytes,
                    send_flags,
                    .{
                        .ts = .{
                            .sec = @intCast(failure_reply_deadline_ns / std.time.ns_per_s),
                            .nsec = @intCast(failure_reply_deadline_ns % std.time.ns_per_s),
                        },
                        .flags = linux.IORING_TIMEOUT_ABS | linux.IORING_TIMEOUT_BOOTTIME,
                    },
                );
            },
            else => unreachable,
        }
    }

    pub fn enqueue_connection_close(self: *Socks5Proxy, connection: *Connection) void {
        // TODO: connection.state == .terminated
        assert(connection.state == .terminating or (connection.state == .terminating_with_reply and connection.state.terminating_with_reply != .success));
        self.enqueue_close(&connection.inflight_operation, connection.socket);
    }

    // Enqueues a receive using the buffer_ptr. It doesn't take into account the current state.
    // So avoid using it if you're in the middle of a negotiation phase like during auth negotiation
    // where you need to read into the middle of the buffer after having received some previous bytes.
    pub fn enqueue_connection_recv(
        self: *Socks5Proxy,
        connection: *Connection,
        timeout: ?struct { flags: u32, ts: linux.kernel_timespec },
    ) void {
        assert(connection.state != .terminated and connection.state != .terminating and connection.state != .terminating_with_reply);

        if (connection.kind == .client_tcp) {
            // As described in the doc for the function, we're only allowed to call this function
            // for a tcp client in the first read during a negotiation phase.
            switch (connection.state) {
                .command_negotiation => assert(connection.state.command_negotiation == 0),
                .auth_method_negotiation => assert(connection.state.auth_method_negotiation == 0),
                else => {},
            }
        }

        const recv_flags = 0;
        self.enqueue_socket_recv(
            &connection.inflight_operation,
            connection.socket,
            connection.buffer_ptr,
            recv_flags,
            if (timeout) |value| .{
                .ts = value.ts,
                .flags = value.flags,
            } else null,
        );
    }

    pub fn enqueue_socket_send(
        self: *Socks5Proxy,
        operation: *Operation,
        socket: linux.fd_t,
        buffer: []const u8,
        flags: u32,
        timeout: ?struct { flags: u32, ts: linux.kernel_timespec },
    ) void {
        assert(socket > 2);
        assert(buffer.len > 0);
        if (timeout) |value| {
            assert(value.ts.sec > 0 or value.ts.nsec > 0);
        }

        operation.* = .{
            .send = .{
                .socket = socket,
                .buffer = buffer,
                .flags = flags | linux.MSG.NOSIGNAL,
                .timeout = if (timeout) |value| .{
                    .ts = value.ts,
                    .flags = value.flags,
                } else null,
            },
        };

        const user_data: u64 = @intFromPtr(operation);
        if (timeout != null) {
            if (self.sq_space_left() < 2)
                _ = self.submit_all_no_wait() catch unreachable;

            var send_sqe = self.io_ring.send(
                user_data,
                operation.send.socket,
                operation.send.buffer,
                operation.send.flags,
            ) catch unreachable;
            send_sqe.flags = linux.IOSQE_IO_LINK;

            var link_timeout_sqe = self.io_ring.link_timeout(
                user_data,
                &operation.send.timeout.?.ts,
                operation.send.timeout.?.flags,
            ) catch unreachable;
            link_timeout_sqe.flags |= linux.IOSQE_CQE_SKIP_SUCCESS;
        } else {
            _ = self.io_ring.send(
                user_data,
                operation.send.socket,
                operation.send.buffer,
                operation.send.flags,
            ) catch {
                warn_submission_queue_full(.send);
                _ = self.submit_all_no_wait() catch unreachable;
                _ = self.io_ring.send(
                    user_data,
                    operation.send.socket,
                    operation.send.buffer,
                    operation.send.flags,
                ) catch unreachable;
            };
        }
    }

    pub fn enqueue_socket_recv(
        self: *Socks5Proxy,
        operation: *Operation,
        socket: linux.fd_t,
        buffer: []u8,
        flags: u32,
        timeout: ?struct { flags: u32, ts: linux.kernel_timespec },
    ) void {
        assert(socket > 2);
        assert(buffer.len > 0);
        if (timeout) |value| {
            assert(value.ts.sec > 0 or value.ts.nsec > 0);
        }
        operation.* = .{
            .recv = .{
                .socket = socket,
                .buffer = buffer,
                .flags = flags,
                .timeout = if (timeout) |value| .{
                    .ts = value.ts,
                    .flags = value.flags,
                } else null,
            },
        };

        const user_data: u64 = @intFromPtr(operation);
        if (timeout != null) {
            if (self.sq_space_left() < 2)
                _ = self.submit_all_no_wait() catch unreachable;

            var recv_sqe = self.io_ring.recv(user_data, socket, .{ .buffer = buffer }, flags) catch unreachable;
            recv_sqe.flags |= linux.IOSQE_IO_LINK;

            var link_timeout_sqe = self.io_ring.link_timeout(
                user_data,
                &operation.recv.timeout.?.ts,
                operation.recv.timeout.?.flags,
            ) catch unreachable;
            link_timeout_sqe.flags |= linux.IOSQE_CQE_SKIP_SUCCESS;
        } else {
            _ = self.io_ring.recv(user_data, socket, .{ .buffer = buffer }, flags) catch {
                warn_submission_queue_full(.recv);
                _ = self.submit_all_no_wait() catch unreachable;
                _ = self.io_ring.recv(user_data, socket, .{ .buffer = buffer }, flags) catch unreachable;
            };
        }
    }

    pub fn enqueue_close(self: *Socks5Proxy, operation: *Operation, fd: linux.fd_t) void {
        assert(fd > 2);
        operation.* = .{
            .close = .{ .fd = fd },
        };
        const user_data: u64 = @intFromPtr(operation);
        _ = self.io_ring.close(user_data, fd) catch {
            warn_submission_queue_full(.close);
            _ = self.submit_all_no_wait() catch unreachable;
            _ = self.io_ring.close(user_data, fd) catch unreachable;
        };
    }

    pub fn enqueue_log_proxy_state(self: *Socks5Proxy) void {
        if (builtin.mode != .Debug) return;

        var operation: *Operation = &self.log_state_operation;
        assert(operation.* == .log_state);
        assert(self.log_state_interval_sec > 0);

        operation.log_state.ts = .{ .nsec = 0, .sec = self.log_state_interval_sec };
        const user_data: u64 = @intFromPtr(operation);
        const timeout_count = 0; // Makes ring post CQE only when the timeout fires.

        // This will hopefully be enabled before the next merge window.
        const IORING_TIMEOUT_MULTISHOT = 1 << 6;
        const timeout_flags: u32 = IORING_TIMEOUT_MULTISHOT | linux.IORING_TIMEOUT_REALTIME;

        _ = self.io_ring.timeout(user_data, &operation.log_state.ts, timeout_count, timeout_flags) catch {
            warn_submission_queue_full(.timeout);
            _ = self.submit_all_no_wait() catch unreachable;
            _ = self.io_ring.timeout(user_data, &operation.log_state.ts, timeout_count, timeout_flags) catch unreachable;
        };
    }

    pub fn enqueue_read_signalfd(self: *Socks5Proxy) void {
        var operation: *Operation = &self.read_signalfd_operation;
        assert(operation.read_signalfd.fd > 2);

        const offset = 0;
        const user_data: u64 = @intFromPtr(operation);
        _ = self.io_ring.read(
            user_data,
            operation.read_signalfd.fd,
            .{ .buffer = std.mem.asBytes(&operation.read_signalfd.siginfo) },
            offset,
        ) catch {
            warn_submission_queue_full(.read_signalfd);
            _ = self.submit_all_no_wait() catch unreachable;
            _ = self.io_ring.read(
                user_data,
                operation.read_signalfd.fd,
                .{ .buffer = std.mem.asBytes(&operation.read_signalfd.siginfo) },
                offset,
            ) catch unreachable;
        };
    }

    pub fn enqueue_accept_clients(self: *Socks5Proxy) void {
        // NOTE: We need to write to the operation because the field gets repurposed
        // for closing sockets when the server is at capacity. Unlike enqueue_read_signalfd above
        // which doesn't change its internal Operation state.
        assert(self.server_socket > 2);
        self.accept_operation = .{
            .accept = .{
                .socket = self.server_socket,
                .address = undefined, // This will contain the address of the client on successfull accept(2). Which will be an ipv4 address.
                // NOTE(IPv6): We don't use a dual-stack socket on the client facing side.
                // We do however when it comes to servers. Should be changed once IPv6 is fully implemented.
                .address_size = @sizeOf(linux.sockaddr.in),
            },
        };
        const user_data: u64 = @intFromPtr(&self.accept_operation);
        _ = self.io_ring.accept(
            user_data,
            self.accept_operation.accept.socket,
            &self.accept_operation.accept.address.any,
            &self.accept_operation.accept.address_size,
            linux.SOCK.CLOEXEC,
        ) catch {
            warn_submission_queue_full(.accept);
            _ = self.submit_all_no_wait() catch unreachable;
            _ = self.io_ring.accept(
                user_data,
                self.accept_operation.accept.socket,
                &self.accept_operation.accept.address.any,
                &self.accept_operation.accept.address_size,
                linux.SOCK.CLOEXEC,
            ) catch unreachable;
        };
    }

    pub fn next_session_id(self: *Socks5Proxy) SessionId {
        const next_id = self.session_id;
        self.session_id += 1;
        return next_id;
    }

    /// Modified version of tigerbeetle's submit_and_wait_timeout (io/linux.zig).
    /// Returns the number of submitted sqe entries on success. The timeout error is never returned.
    ///
    /// The timeout error is ignored because we're driving the ring at a fixed rate (~10ms).
    ///
    /// min_complete == 0 and timeout_nsec  > 0 => unreachable
    /// min_complete == 0 and timeout_nsec == 0 => submit without waiting
    /// min_complete >  0 and timeout_nsec == 0 => wait indefinitely for min_complete cqes to be available
    /// min_complete >  0 and timeout_nsec  > 0 => submit and wait for timeout or min_complete entries to be available
    pub fn submit_and_wait_timeout(self: *Socks5Proxy, min_complete: u32, timeout_nsec: u63) !u32 {
        assert(self.io_ring.fd > 2);

        var flags: u32 = 0;
        assert(self.io_ring.sq_ring_needs_enter(&flags)); // ensure sqpoll is disabled
        assert(flags == 0);

        if (timeout_nsec > 0)
            assert(min_complete > 0);

        const sqes_to_submit: u32 = self.io_ring.flush_sq();
        if (min_complete > 0) {
            flags |= linux.IORING_ENTER_GETEVENTS;
        }
        flags |= linux.IORING_ENTER_EXT_ARG;

        var timespec: linux.kernel_timespec = .{
            .sec = timeout_nsec / std.time.ns_per_s,
            .nsec = timeout_nsec % std.time.ns_per_s,
        };
        var arg: linux.io_uring_getevents_arg = .{
            .sigmask = 0,
            .sigmask_sz = linux.NSIG / 8,
            .pad = 0,
            .ts = 0,
        };
        if (timeout_nsec > 0) {
            arg.ts = @intFromPtr(&timespec);
        }
        _ = self.enter_with_extended_arg(sqes_to_submit, min_complete, flags, arg) catch |err| switch (err) {
            // This error concerns the CQEs when min_complete > 0, the SQEs were submitted to the kernel regardless so we ignore it.
            error.TIME => {},

            // Only happens on ancient kernels according to Jens.
            // TODO: Dig into different kernel versions to see which ones this can happen on.
            error.BUSY => unreachable,

            // TODO: Are there errors which get reported but the SQEs were still submitted to the kernel?
            else => return err,
        };
        self.stats.total_sqes_submitted += sqes_to_submit;

        assert(self.sq_space_left() >= 2);
        return sqes_to_submit;
    }

    pub fn enter_with_extended_arg(self: *Socks5Proxy, to_submit: u32, min_complete: u32, flags: u32, arg: linux.io_uring_getevents_arg) OsError!u32 {
        assert(self.io_ring.fd > 2);
        assert((self.io_ring.features & linux.IORING_FEAT_EXT_ARG) != 0);

        assert((flags & linux.IORING_ENTER_EXT_ARG) != 0);
        if (min_complete > 0)
            assert((flags & linux.IORING_ENTER_GETEVENTS) != 0);

        if (arg.ts > 0)
            assert(min_complete > 0);

        const submitted_entries_count = linux.syscall6(
            .io_uring_enter,
            @intCast(self.io_ring.fd),
            to_submit,
            min_complete,
            flags,
            @intFromPtr(&arg),
            @sizeOf(linux.io_uring_getevents_arg),
        );
        const errno = linux.errno(submitted_entries_count);
        if (errno != .SUCCESS)
            return errno_as_error(errno);

        assert(submitted_entries_count <= std.math.maxInt(u32));
        const submitted_entries_count_u32: u32 = @intCast(submitted_entries_count);

        assert(submitted_entries_count_u32 == to_submit); // IORING_SETUP_SUBMIT_ALL
        return submitted_entries_count_u32;
    }

    pub fn submit_all_no_wait(self: *Socks5Proxy) !u32 {
        return self.submit_and_wait_timeout(0, 0);
    }

    pub fn sq_space_left(self: *Socks5Proxy) u32 {
        const used_sqes_count: u32 = self.io_ring.sq_ready();
        assert(used_sqes_count <= self.io_ring.sq.sqes.len);
        assert(self.io_ring.sq.sqes.len <= std.math.maxInt(u16));
        return @as(u32, @intCast(self.io_ring.sq.sqes.len)) - used_sqes_count;
    }

    // TODO: Maybe track how many of these were generated ?
    pub fn warn_submission_queue_full(operation_name: @EnumLiteral()) void {
        std.log.debug("{any}: submission queue is full. consider readjusting the ring size.", .{operation_name});
    }

    pub fn shutdown_deinit(self: *Socks5Proxy) void {
        self.io_ring.deinit();
    }

    pub fn deinit(self: *Socks5Proxy, allocator: Allocator) void {
        _ = linux.close(self.read_signalfd_operation.read_signalfd.fd);
        net.close_socket(self.server_socket);
        self.io_ring.deinit();
        self.buffer_pool.deinit(allocator);
        self.pending_clients.deinit(allocator);
        self.active_sessions.deinit(allocator);
        self.* = undefined;
    }
};

pub fn main(init: std.process.Init) !void {
    _ = &init.io;
    const allocator = std.heap.page_allocator;
    const address_v4 = "127.0.0.1";
    const address_v6 = "::1";

    const ipv4_address = try IP_Address.parse(address_v4, constants.socks_port);
    const ipv6_address = try IP_Address.parse(address_v6, 0);

    const proxy_config = ProxyConfig{
        .io_ring_size = 256,
        .max_clients_count = 8,
        .max_udp_destinations = 32,
        .listen_backlog = 64,
        .defer_accept_timeout_sec = 10,
        .ipv4_address = ipv4_address.ip4,
        .ipv6_address = ipv6_address.ip6,
        .forbidden_dst_ports = &.{},
        .forbidden_dst_ipv4_addresses = &.{},
        .forbidden_dst_ipv6_addresses = &.{},
        .forbidden_dst_domain_names = &.{},
    };
    var socks_proxy = try Socks5Proxy.init(proxy_config, allocator);
    defer socks_proxy.deinit(allocator);

    std.log.info("proxy listening on {s}:{d}. replying from both {s} and {s}. serving at most {d} clients.", .{
        address_v4,
        constants.socks_port,

        address_v4,
        address_v6,

        proxy_config.max_clients_count,
    });
    try socks_proxy.main_loop();
}
