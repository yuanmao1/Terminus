//! libssh2-backed SSH client: TCP connect, handshake, **check the host key**,
//! authenticate, run one command over a session channel.
//!
//! The third of those is not optional and is not a separate call. `connect`
//! takes the trust root it checks against as a required argument and refuses
//! before it returns, so there is no way to obtain a usable session whose host
//! key nobody looked at. See the host key section below for why the check is
//! shaped that way.
//!
//! The TCP socket is created with the C socket API (winsock on Windows)
//! rather than std.Io.net: on Windows the std Io implementation hands out raw
//! AFD device handles, which libssh2's internal send()/recv() cannot use.
//! Blocking mode throughout — fine for the M1 CLI process model. The M3
//! daemon revisits this with long-lived sessions.
const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const c = @import("ssh2");
// The local-stdin reader and its ring live in `tty/InputQueue.zig`: the
// interactive PTY pump needs the same back-pressure boundary and the same
// Windows read-cancellation primitive that `tunnel` does.
const InputQueueModule = @import("../tty/InputQueue.zig");
const InputQueue = InputQueueModule.InputQueue;
const inputPump = InputQueueModule.inputPump;
const cancelInputRead = InputQueueModule.cancelInputRead;
// The input channel hashes what it sends as it sends it. `digest` imports only
// `std`, so this closes no cycle, and taking a second pass over the source
// instead would be both slower and a chance for the count and the digest to
// describe different bytes.
const digest = @import("../digest.zig");

const Client = @This();

socket: c.libssh2_socket_t,
session: *c.LIBSSH2_SESSION,

/// libssh2_init is process-global; the CLI is single-threaded so a plain
/// flag suffices.
var libssh2_ready = false;

/// Process-wide libssh2 (and, on Windows, Winsock) initialization. The daemon calls this on its
/// main thread before it accepts concurrent clients; direct CLI processes reach
/// it lazily from `connect`.
pub fn initialize() ConnectError!void {
    if (libssh2_ready) return;
    if (builtin.os.tag == .windows) {
        var wsa: c.WSADATA = undefined;
        if (c.WSAStartup((2 << 8) | 2, &wsa) != 0) return error.Libssh2Init;
    }
    if (c.libssh2_init(0) != 0) return error.Libssh2Init;
    libssh2_ready = true;
}

/// Flip to true and rebuild to dump libssh2 protocol trace to stderr.
const trace_enabled = false;

/// Failure detail for `connect` errors, which have no live session for
/// `errorMessage` to query. Single-threaded CLI, module-level is fine.
var connect_error_buf: [512]u8 = undefined;
var connect_error: []const u8 = "";

pub fn lastConnectError() []const u8 {
    return connect_error;
}

// --- the host key ------------------------------------------------------------
//
// Until this section existed, `connect` completed the handshake and returned:
// every connection was trust-on-every-use and a machine in the path could be
// the server. What follows is the whole of the check, and three things about
// where it lives are load-bearing rather than tidy.
//
// **It is inside `connect`.** There is no entry point that hands back a
// `Client` and leaves a `verify` to the caller, because that is the shape in
// which one path forgets. `connect` takes the trust root as a required
// argument — no default, no second overload — so a session cannot be
// constructed without one being named.
//
// **The lookup is never told what it will be compared against.** `Pins.recorded`
// receives a key type and answers with what the store has for it. It does not
// see the presented fingerprint, so a caller cannot arrange for the two to
// agree; the comparison is `judge`'s, here, where nothing above can reach it.
// That is what makes "every session goes through the check" a property of the
// types rather than a list of call sites somebody kept up to date.
//
// **The decision is a pure function.** There is no server in this repository's
// tests to hand a real handshake to — the one test host's key exists only inside
// a database no test may open — so a decision buried in the socket path could
// only ever be reviewed. `judge` and `refusalFor` take values and return values,
// so the rules are driven against real stores and the reviewed part is narrowed
// to the two libssh2 calls that read the key.

/// SHA-256 as OpenSSH prints a host key fingerprint: `SHA256:` and then
/// unpadded base64, which is 43 characters for 32 bytes.
pub const fingerprint_text_len = "SHA256:".len + 43;

/// The canonical text of a host key fingerprint.
///
/// Into the caller's buffer rather than allocated, for the reason `digest.hex`
/// is: the width is a compile-time constant and `connect` has no allocator.
/// Formatted the way `ssh-keyscan` prints it, so an operator can hold the two
/// against each other by eye without converting either.
pub fn formatFingerprint(out: *[fingerprint_text_len]u8, sha256: [32]u8) void {
    const encoder = std.base64.standard_no_pad.Encoder;
    @memcpy(out[0.."SHA256:".len], "SHA256:");
    _ = encoder.encode(out["SHA256:".len..], &sha256);
}

/// Whether `text` is a fingerprint this build could ever match a key against.
///
/// Used on the one supplied by an operator to `server pin --fingerprint`. A pin
/// in any other shape is not wrong later, it is wrong forever: it is compared
/// byte-for-byte against `formatFingerprint`'s output, so a hex digest or an
/// MD5 fingerprint or a padded base64 one would refuse every connection to that
/// host and read as a key mismatch while doing it.
pub fn isCanonicalFingerprint(text: []const u8) bool {
    if (text.len != fingerprint_text_len) return false;
    if (!std.mem.startsWith(u8, text, "SHA256:")) return false;
    for (text["SHA256:".len..]) |ch| {
        const ok = (ch >= 'A' and ch <= 'Z') or (ch >= 'a' and ch <= 'z') or
            (ch >= '0' and ch <= '9') or ch == '+' or ch == '/';
        if (!ok) return false;
    }
    return true;
}

/// libssh2's host key type, under the name OpenSSH and `ssh-keyscan` use — the
/// third of `host_pins`'s three key columns.
///
/// The *negotiated method* name is not usable for this and the difference
/// matters: for an RSA host key that name is whichever of `rsa-sha2-512`,
/// `rsa-sha2-256` or `ssh-rsa` the two ends agreed on, which identifies a
/// signature algorithm rather than a key. A pin keyed on it would stop matching
/// the moment either end's preferences moved, and the operator would be shown a
/// key mismatch for a host whose key never changed. The type libssh2 reports is
/// the key itself.
///
/// `null` for a type this build has no name for. A refusal and not a fallback:
/// a pin has to be keyed on something stable, and an integer libssh2 added
/// after this build is not a name an operator can record.
pub fn keyTypeName(libssh2_type: c_int) ?[]const u8 {
    return switch (libssh2_type) {
        c.LIBSSH2_HOSTKEY_TYPE_RSA => "ssh-rsa",
        c.LIBSSH2_HOSTKEY_TYPE_DSS => "ssh-dss",
        c.LIBSSH2_HOSTKEY_TYPE_ECDSA_256 => "ecdsa-sha2-nistp256",
        c.LIBSSH2_HOSTKEY_TYPE_ECDSA_384 => "ecdsa-sha2-nistp384",
        c.LIBSSH2_HOSTKEY_TYPE_ECDSA_521 => "ecdsa-sha2-nistp521",
        c.LIBSSH2_HOSTKEY_TYPE_ED25519 => "ssh-ed25519",
        else => null,
    };
}

/// The host key a server presented, in the two terms a pin is keyed and
/// compared on.
pub const HostKey = struct {
    /// One of `keyTypeName`'s literals, so it outlives the session it was read
    /// from and can be stored without being copied first.
    key_type: []const u8,
    /// `SHA256:`+base64, held as an array rather than a slice. Not tidiness:
    /// a slice would have to point at a buffer with a shorter life than the
    /// observation itself, which is the exact failure
    /// `daemon/protocol.Accounting.Stream.sha256` records.
    fingerprint: [fingerprint_text_len]u8,

    pub fn text(self: *const HostKey) []const u8 {
        return &self.fingerprint;
    }
};

/// What a connection's host key is checked against.
///
/// Two members, and the closedness is the claim: one of them checks and the
/// other refuses, so there is no third state in which a session opens
/// unchecked. A permissive variant added here fails
/// `gate: the trust root has no member that opens a session without a pin`.
pub const TrustRoot = union(enum) {
    /// A trust store to ask. See `Pins`.
    pins: Pins,
    /// The caller has no trust store to ask, so no session may be opened at
    /// all: `connect` refuses before it dials.
    ///
    /// This is the daemon's position. Its protocol carries auth material in
    /// every request precisely so the daemon never touches sqlite, so it has no
    /// pin to check against and cannot acquire one — see
    /// `daemon/Server.connectFor`. Named rather than left as an absence,
    /// because "there is no trust root" and "trust anything" must not be the
    /// same value.
    none,

    pub const Pins = struct {
        context: *anyopaque,
        /// The active pin's fingerprint text for `key_type`, or null when the
        /// store has none.
        ///
        /// **It is not told what the presented key was**, and that is what makes
        /// the check unfakeable from above: a lookup that cannot see the value
        /// it will be compared against cannot be arranged to agree with it. The
        /// strongest thing a wrong lookup can do is refuse a connection that
        /// should have been allowed.
        recorded: *const fn (context: *anyopaque, key_type: []const u8) ?[]const u8,
        /// Whether a key type with no pin may be accepted, so the caller can
        /// record what was seen.
        ///
        /// False by default and never derived from the absence of a pin —
        /// "nothing is recorded for this host" is precisely the state an
        /// attacker arranges. One command sets it, by name.
        trust_on_first_use: bool = false,
    };
};

/// What a presented key means against a trust root.
pub const Verdict = enum {
    /// It is the key the active pin records.
    matches_pin,
    /// Nothing is recorded for this key type and the caller asked for first-use
    /// trust by name. The connection proceeds and the caller records what
    /// `connect` observed.
    first_use,
    /// Nothing is recorded for this key type. The default answer.
    not_pinned,
    /// A pin exists and this is a different key. Never a warning, never a
    /// prompt, and never an automatic update.
    mismatch,
    /// There was nothing to check against, so nothing was dialled.
    no_trust_root,

    /// Whether a session may exist after this verdict.
    pub fn admits(v: Verdict) bool {
        return switch (v) {
            .matches_pin, .first_use => true,
            .not_pinned, .mismatch, .no_trust_root => false,
        };
    }
};

/// The whole host key decision, as a function of two values.
///
/// Pure on purpose — see the section header. `connect` calls this and obeys it;
/// the gates call it against real sqlite stores, which is the only way any of
/// these rules can be *proven* in a tree with no server to handshake with.
pub fn judge(trust: TrustRoot, key: HostKey) Verdict {
    const pins = switch (trust) {
        .none => return .no_trust_root,
        .pins => |p| p,
    };
    const recorded = pins.recorded(pins.context, key.key_type) orelse
        return if (pins.trust_on_first_use) .first_use else .not_pinned;
    // Not constant-time, deliberately: both sides of this comparison are public
    // — anybody who can reach the host can ask it for its key — so there is no
    // secret here for a timing difference to leak.
    if (std.mem.eql(u8, recorded, &key.fingerprint)) return .matches_pin;
    // A first-use request does not reach here and must not: `trust_on_first_use`
    // means "record a host nothing is known about", never "replace what is
    // known". Rotation is the deliberate act that replaces a pin, and it takes
    // the new fingerprint from the operator.
    return .mismatch;
}

/// The error a verdict refuses with, or null when the session may live.
///
/// Split from `judge` so the mapping is total by inspection and drivable
/// without a socket: `gate: every verdict that is not a match refuses the
/// connection` walks every member of `Verdict` through this.
pub fn refusalFor(v: Verdict) ?ConnectError {
    return switch (v) {
        .matches_pin, .first_use => null,
        .not_pinned => error.HostKeyNotPinned,
        .mismatch => error.HostKeyMismatch,
        .no_trust_root => error.NoTrustRoot,
    };
}

/// Restricts host-key negotiation to key types for which this trust root has
/// an active pin. A server may own several host keys and libssh2 is otherwise
/// free to choose a different one on a later handshake; post-handshake checking
/// would then refuse a healthy host merely because that unpinned type won.
///
/// RSA's negotiation names are signature algorithms, while the pin is keyed by
/// the stable key type `ssh-rsa`, so all three RSA method names are admitted by
/// that one pin. TOFU deliberately skips this restriction: its job is to
/// observe the type the server naturally presents.
fn pinnedHostkeyMethods(trust: TrustRoot, out: *[192:0]u8) ?[:0]const u8 {
    const pins = switch (trust) {
        .none => return null,
        .pins => |p| p,
    };
    if (pins.trust_on_first_use) return null;

    const choices = [_]struct { key_type: []const u8, methods: []const u8 }{
        .{ .key_type = "ssh-ed25519", .methods = "ssh-ed25519" },
        .{ .key_type = "ecdsa-sha2-nistp521", .methods = "ecdsa-sha2-nistp521" },
        .{ .key_type = "ecdsa-sha2-nistp384", .methods = "ecdsa-sha2-nistp384" },
        .{ .key_type = "ecdsa-sha2-nistp256", .methods = "ecdsa-sha2-nistp256" },
        .{ .key_type = "ssh-rsa", .methods = "rsa-sha2-512,rsa-sha2-256,ssh-rsa" },
        .{ .key_type = "ssh-dss", .methods = "ssh-dss" },
    };
    var used: usize = 0;
    for (choices) |choice| {
        if (pins.recorded(pins.context, choice.key_type) == null) continue;
        if (used != 0) {
            out[used] = ',';
            used += 1;
        }
        @memcpy(out[used .. used + choice.methods.len], choice.methods);
        used += choice.methods.len;
    }
    if (used == 0) return null;
    out[used] = 0;
    return out[0..used :0];
}

/// The key the far side proved it holds, read after a completed handshake.
///
/// The one part of this section a test cannot reach, and it is two libssh2
/// calls wide on purpose: everything that decides anything is above, in `judge`.
fn presentedKey(session: *c.LIBSSH2_SESSION) ?HostKey {
    var len: usize = 0;
    var kind: c_int = 0;
    const blob = c.libssh2_session_hostkey(session, &len, &kind);
    if (blob == null or len == 0) return null;
    const name = keyTypeName(kind) orelse return null;
    var sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(blob[0..len], &sha, .{});
    var out: HostKey = .{ .key_type = name, .fingerprint = undefined };
    formatFingerprint(&out.fingerprint, sha);
    return out;
}

pub const ConnectError = error{
    Libssh2Init,
    HostNotFound,
    ConnectFailed,
    HandshakeFailed,
    HostNameTooLong,
    OutOfMemory,
    /// The caller named no trust store, so there was nothing to check the
    /// host's key against. Refused before the dial.
    NoTrustRoot,
    /// The handshake completed and libssh2 offered no host key, or offered one
    /// of a type this build cannot name. Refused rather than waved through: a
    /// key that cannot be identified cannot be pinned.
    HostKeyUnreadable,
    /// No pin is recorded for the key type this host presented.
    HostKeyNotPinned,
    /// A pin is recorded and the host presented a different key.
    HostKeyMismatch,
};

/// TCP connect, handshake, and the host key check — in that order, and all of
/// it before a `Client` exists.
///
/// `observed` carries what the far side presented and is written the moment a
/// key can be read, on the failing paths as well as the succeeding one: the
/// refusal an operator sees has to name the fingerprint that was rejected, and
/// an error set cannot carry it. It is set to null before anything can fail, so
/// a caller reading it after an error is reading this call's observation rather
/// than the last call's.
///
/// **Nothing survives a refused key.** The two `errdefer`s below cover every
/// error return past them, so a mismatch frees the session and closes the
/// socket on its way out — there is no half-open handle and no `Client` value
/// for a caller to find a use for.
pub fn connect(
    host: []const u8,
    port: u16,
    trust: TrustRoot,
    observed: *?HostKey,
) ConnectError!Client {
    connect_error = "";
    observed.* = null;

    // Before the socket, not after the handshake. A caller with nothing to
    // check against has no business completing a handshake, and refusing later
    // would still have told whatever is in the path that we are here.
    if (trust == .none) return error.NoTrustRoot;

    try initialize();

    const socket = try tcpConnect(host, port);
    errdefer closeSocket(socket);

    const session = c.libssh2_session_init_ex(null, null, null, null) orelse
        return error.OutOfMemory;
    errdefer _ = c.libssh2_session_free(session);

    c.libssh2_session_set_blocking(session, 1);
    c.libssh2_session_set_timeout(session, 30_000);

    var hostkey_methods_buf: [192:0]u8 = undefined;
    if (pinnedHostkeyMethods(trust, &hostkey_methods_buf)) |methods| {
        if (c.libssh2_session_method_pref(session, c.LIBSSH2_METHOD_HOSTKEY, methods.ptr) != 0)
            return error.HandshakeFailed;
    }

    if (c.libssh2_session_handshake(session, socket) != 0) {
        var msg: [*c]u8 = undefined;
        var len: c_int = 0;
        _ = c.libssh2_session_last_error(session, &msg, &len, 0);
        if (msg != null and len > 0) {
            const n = @min(@as(usize, @intCast(len)), connect_error_buf.len);
            @memcpy(connect_error_buf[0..n], msg[0..n]);
            connect_error = connect_error_buf[0..n];
        }
        return error.HandshakeFailed;
    }

    const key = presentedKey(session) orelse return error.HostKeyUnreadable;
    observed.* = key;
    if (refusalFor(judge(trust, key))) |refusal| return refusal;

    return .{ .socket = socket, .session = session };
}

pub fn deinit(client: *Client) void {
    // Same deadline, same reason as `Pty.close`: the default is to wait
    // forever, and a disconnect handshake with a peer that has already gone is
    // exactly the case where that shows up.
    c.libssh2_session_set_timeout(client.session, teardown_timeout_ms);
    _ = c.libssh2_session_disconnect_ex(client.session, c.SSH_DISCONNECT_BY_APPLICATION, "bye", "");
    _ = c.libssh2_session_free(client.session);
    closeSocket(client.socket);
    client.* = undefined;
}

/// Most recent libssh2 error message; owned by the session.
pub fn errorMessage(client: *const Client) []const u8 {
    var msg: [*c]u8 = undefined;
    var len: c_int = 0;
    _ = c.libssh2_session_last_error(client.session, &msg, &len, 0);
    if (msg == null or len <= 0) return "unknown libssh2 error";
    return msg[0..@intCast(len)];
}

pub const Auth = union(enum) {
    password: []const u8,
    key: struct {
        private: []const u8,
        public: ?[]const u8 = null,
        passphrase: ?[]const u8 = null,
    },
};

pub const AuthError = error{ AuthFailed, UnsupportedKeyFormat };

/// Private key formats, and which ones the crypto backend this binary was
/// built with can use.
///
/// **Windows (WinCNG): PKCS#1 PEM RSA only.** Everything else must be rejected
/// *before* reaching libssh2: feeding it any other format does not fail
/// cleanly — it wedges the session (observed with OPENSSH-format RSA and PEM
/// EC keys: the auth call never returns and ignores the session timeout).
///
/// **Linux/macOS (mbedTLS): RSA and ECDSA in PEM, PKCS#8 or OpenSSH form.**
/// mbedTLS fails cleanly on what it cannot read. ed25519 is out on both
/// backends; an OpenSSH file names its key type in clear (even when the key is
/// passphrase-protected), so that refusal happens at `key add`, not at auth.
pub const KeyFormat = enum {
    pem_rsa, // -----BEGIN RSA PRIVATE KEY----- (PKCS#1)
    pem_ec, // -----BEGIN EC PRIVATE KEY----- (SEC1)
    pkcs8, // -----BEGIN (ENCRYPTED) PRIVATE KEY-----
    openssh_rsa, // -----BEGIN OPENSSH PRIVATE KEY-----, ssh-rsa
    openssh_ecdsa, // ..., ecdsa-sha2-nistp256/384/521
    openssh_ed25519, // ..., ssh-ed25519 — no backend supports it
    openssh_other, // ..., anything else, or a file that does not parse
    unknown,

    pub fn detect(key_bytes: []const u8) KeyFormat {
        if (std.mem.indexOf(u8, key_bytes, "BEGIN OPENSSH PRIVATE KEY") != null) {
            var buffer: [openssh_decode_max]u8 = undefined;
            const key = OpensshPublic.read(key_bytes, &buffer) orelse return .openssh_other;
            if (std.mem.eql(u8, key.type, "ssh-rsa")) return .openssh_rsa;
            if (std.mem.startsWith(u8, key.type, "ecdsa-sha2-nistp")) return .openssh_ecdsa;
            if (std.mem.eql(u8, key.type, "ssh-ed25519")) return .openssh_ed25519;
            return .openssh_other;
        }
        if (std.mem.indexOf(u8, key_bytes, "BEGIN RSA PRIVATE KEY") != null) return .pem_rsa;
        if (std.mem.indexOf(u8, key_bytes, "BEGIN EC PRIVATE KEY") != null) return .pem_ec;
        if (std.mem.indexOf(u8, key_bytes, "BEGIN ENCRYPTED PRIVATE KEY") != null) return .pkcs8;
        if (std.mem.indexOf(u8, key_bytes, "BEGIN PRIVATE KEY") != null) return .pkcs8;
        return .unknown;
    }

    pub fn supported(format: KeyFormat) bool {
        if (builtin.os.tag == .windows) return format == .pem_rsa;
        return switch (format) {
            .pem_rsa, .pem_ec, .pkcs8, .openssh_rsa, .openssh_ecdsa => true,
            .openssh_ed25519, .openssh_other, .unknown => false,
        };
    }

    /// User-facing conversion instructions for unsupported formats.
    pub fn adviceFor(format: KeyFormat) []const u8 {
        if (builtin.os.tag != .windows) return switch (format) {
            .openssh_ed25519 =>
            \\ed25519 keys are not supported by Terminus's crypto backend. Generate a
            \\dedicated ECDSA (or RSA) key for Terminus and add its .pub to the server:
            \\  ssh-keygen -t ecdsa -b 256 -f terminus_key
            ,
            else =>
            \\Unrecognized private key. Terminus reads RSA and ECDSA keys in OpenSSH,
            \\PEM or PKCS#8 form (ed25519 is not supported). Generate one:
            \\  ssh-keygen -t ecdsa -b 256 -f terminus_key
            ,
        };
        return switch (format) {
            .openssh_rsa, .openssh_ecdsa, .openssh_ed25519, .openssh_other =>
            \\OPENSSH-format private keys are not supported by the Windows crypto backend.
            \\If this is an RSA key, convert a COPY to PEM (rewrites the file in place):
            \\  copy id_rsa id_rsa.pem && ssh-keygen -p -m PEM -f id_rsa.pem -N ""
            \\ed25519/ECDSA keys cannot be used at all (backend limitation). Generate a
            \\dedicated RSA key for Terminus and add its .pub to the server:
            \\  ssh-keygen -t rsa -b 4096 -m PEM -f terminus_key
            ,
            .pem_ec =>
            \\EC (ECDSA) private keys are not supported by the Windows crypto backend.
            \\Generate a dedicated RSA key for Terminus and add its .pub to the server:
            \\  ssh-keygen -t rsa -b 4096 -m PEM -f terminus_key
            ,
            .pkcs8 =>
            \\PKCS#8-format private keys are not supported. Convert to traditional PEM:
            \\  openssl rsa -in key.pk8 -out key.pem -traditional
            ,
            else =>
            \\Unrecognized private key format. Terminus needs a PKCS#1 PEM RSA key
            \\("-----BEGIN RSA PRIVATE KEY-----"). Generate one:
            \\  ssh-keygen -t rsa -b 4096 -m PEM -f terminus_key
            ,
        };
    }
};

/// Upper bound on a decoded "openssh-key-v1" file. A 16384-bit RSA key with a
/// passphrase is under 10 KiB; anything larger is not a key this reads.
const openssh_decode_max = 16 * 1024;

/// Longest key passphrase `authenticate` will hand libssh2.
const passphrase_max = 1024;

/// The public half of an "openssh-key-v1" private key file. It sits in clear
/// ahead of the (possibly encrypted) private section, so reading it needs no
/// passphrase and no crypto.
const OpensshPublic = struct {
    type: []const u8,
    blob: []const u8,

    /// `buffer` receives the decoded file; the result points into it.
    fn read(file: []const u8, buffer: *[openssh_decode_max]u8) ?OpensshPublic {
        const begin = "-----BEGIN OPENSSH PRIVATE KEY-----";
        const start = (std.mem.indexOf(u8, file, begin) orelse return null) + begin.len;
        const stop = std.mem.indexOfPos(u8, file, start, "-----END") orelse return null;
        var text: [openssh_decode_max * 4 / 3 + 4]u8 = undefined;
        var text_len: usize = 0;
        for (file[start..stop]) |ch| {
            if (std.ascii.isWhitespace(ch)) continue;
            if (text_len == text.len) return null;
            text[text_len] = ch;
            text_len += 1;
        }
        const decoder = std.base64.standard.Decoder;
        const size = decoder.calcSizeForSlice(text[0..text_len]) catch return null;
        if (size > buffer.len) return null;
        decoder.decode(buffer[0..size], text[0..text_len]) catch return null;
        var rest: []const u8 = buffer[0..size];

        const magic = "openssh-key-v1\x00";
        if (!std.mem.startsWith(u8, rest, magic)) return null;
        rest = rest[magic.len..];
        _ = sshString(&rest) orelse return null; // cipher
        _ = sshString(&rest) orelse return null; // kdf
        _ = sshString(&rest) orelse return null; // kdf options
        if (rest.len < 4 or std.mem.readInt(u32, rest[0..4], .big) != 1) return null;
        rest = rest[4..];
        const blob = sshString(&rest) orelse return null;
        var in_blob = blob;
        const key_type = sshString(&in_blob) orelse return null;
        return .{ .type = key_type, .blob = blob };
    }

    fn sshString(rest: *[]const u8) ?[]const u8 {
        if (rest.len < 4) return null;
        const len = std.mem.readInt(u32, rest.*[0..4], .big);
        if (rest.len - 4 < len) return null;
        const value = rest.*[4 .. 4 + len];
        rest.* = rest.*[4 + len ..];
        return value;
    }

    /// The `.pub` line libssh2 reads: "<type> <base64 blob>".
    fn line(key: OpensshPublic, out: []u8) ?[]const u8 {
        const encoder = std.base64.standard.Encoder;
        const need = key.type.len + 1 + encoder.calcSize(key.blob.len);
        if (need > out.len) return null;
        @memcpy(out[0..key.type.len], key.type);
        out[key.type.len] = ' ';
        _ = encoder.encode(out[key.type.len + 1 .. need], key.blob);
        return out[0..need];
    }
};

test "an OpenSSH private key names its type and yields the .pub line ssh-keygen wrote" {
    const t = std.testing;
    // Throwaway keys generated for this test, authorized nowhere.
    const ecdsa =
        \\-----BEGIN OPENSSH PRIVATE KEY-----
        \\b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
        \\1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQTKemYTyL79pY8QZAMhc1R13US9pK45
        \\yvaazlxPgj93YcCt+bdxYzrVDUTwuhOsRkAknm/T1VusernnAvYMMJu6AAAAmNr12rba9d
        \\q2AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBMp6ZhPIvv2ljxBk
        \\AyFzVHXdRL2krjnK9prOXE+CP3dhwK35t3FjOtUNRPC6E6xGQCSeb9PVW6x6uecC9gwwm7
        \\oAAAAgCVvQJJdevbz93TDCHnSFBKxBCq3F9ZD/BE591vbfVH4AAAAA
        \\-----END OPENSSH PRIVATE KEY-----
        \\
    ;
    const ed25519 =
        \\-----BEGIN OPENSSH PRIVATE KEY-----
        \\b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
        \\QyNTUxOQAAACDSZCG8x7UJHNr8iwRtqflJfpz8/wozt0ITnFwZusITHAAAAIgHMKrTBzCq
        \\0wAAAAtzc2gtZWQyNTUxOQAAACDSZCG8x7UJHNr8iwRtqflJfpz8/wozt0ITnFwZusITHA
        \\AAAECWHtsV4yssU4Jp5f4uj9BJVh+ruVQ+u24FndkYHSF2b9JkIbzHtQkc2vyLBG2p+Ul+
        \\nPz/CjO3QhOcXBm6whMcAAAAAAECAwQF
        \\-----END OPENSSH PRIVATE KEY-----
        \\
    ;
    try t.expectEqual(KeyFormat.openssh_ecdsa, KeyFormat.detect(ecdsa));
    try t.expectEqual(KeyFormat.openssh_ed25519, KeyFormat.detect(ed25519));
    try t.expect(!KeyFormat.openssh_ed25519.supported());
    try t.expectEqual(
        builtin.os.tag != .windows,
        KeyFormat.openssh_ecdsa.supported(),
    );
    // A damaged body is still an OpenSSH file, and is refused rather than guessed.
    try t.expectEqual(KeyFormat.openssh_other, KeyFormat.detect(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
    ));

    var decoded: [openssh_decode_max]u8 = undefined;
    var out: [512]u8 = undefined;
    const key = OpensshPublic.read(ecdsa, &decoded).?;
    try t.expectEqualStrings(
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBMp6ZhPIvv2ljxBkAyFzVHXdRL2krjnK9prOXE+CP3dhwK35t3FjOtUNRPC6E6xGQCSeb9PVW6x6uecC9gwwm7o=",
        key.line(&out).?,
    );
}

pub fn authenticate(client: *Client, username: []const u8, auth: Auth) AuthError!void {
    if (auth == .key) {
        // Guard: see KeyFormat docs — unsupported formats wedge libssh2.
        if (!KeyFormat.detect(auth.key.private).supported())
            return error.UnsupportedKeyFormat;
    }
    // libssh2's mbedTLS backend derives a public key only from PEM/PKCS#8, so
    // an OpenSSH file with no separate .pub gets its own public half passed in.
    var decoded: [openssh_decode_max]u8 = undefined;
    var public_line: [openssh_decode_max * 4 / 3 + 64]u8 = undefined;
    const public: ?[]const u8 = switch (auth) {
        .password => null,
        .key => |key| key.public orelse derived: {
            const found = OpensshPublic.read(key.private, &decoded) orelse break :derived null;
            break :derived found.line(&public_line);
        },
    };
    // libssh2 takes the passphrase as a C string and measures it with strlen;
    // the stored one is a slice with no terminator after it.
    var passphrase_z: [passphrase_max:0]u8 = undefined;
    const passphrase: ?[*:0]const u8 = switch (auth) {
        .password => null,
        .key => |key| if (key.passphrase) |p| (std.fmt.bufPrintSentinel(&passphrase_z, "{s}", .{p}, 0) catch
            return error.AuthFailed).ptr else null,
    };
    const rc = switch (auth) {
        .password => |password| c.libssh2_userauth_password_ex(
            client.session,
            username.ptr,
            @intCast(username.len),
            password.ptr,
            @intCast(password.len),
            null,
        ),
        .key => |key| c.libssh2_userauth_publickey_frommemory(
            client.session,
            username.ptr,
            username.len,
            if (public) |p| p.ptr else null,
            if (public) |p| p.len else 0,
            key.private.ptr,
            key.private.len,
            passphrase,
        ),
    };
    if (rc != 0) return error.AuthFailed;
}

pub const ExecResult = struct {
    exit_code: i32,
    stdout: []u8,
    stderr: []u8,
};

pub const ExecError = error{
    ChannelOpenFailed,
    ExecFailed,
    InputEofNotSent,
    ReadFailed,
    OutOfMemory,
    /// The far side replied with a refusal it issued **before** it had a session,
    /// so the command provably did not run.
    ///
    /// Distinct from `ExecFailed` because the two settle differently and only one
    /// of them is a guess: this one licenses `proven_failure`, which leaves the
    /// scope free, while `ExecFailed` after submission is `indeterminate`, which
    /// does not. Only the daemon transport produces it — a direct connection
    /// refuses before `execution.begin` and never reaches a settle at all.
    RemoteRefused,
};

// --- direct TCP stdio tunnel -------------------------------------------------
//
// A tunnel is deliberately a different API from `exec`: the bytes are not a
// command's stdout and stdin, and no shell ever sees them.  The SSH session is
// opened by the caller after the normal host-pin check, then this function
// opens libssh2's `direct-tcpip` channel and copies bytes in both directions.
//
// libssh2 is kept on one thread.  A second thread only performs the potentially
// blocking local-stdin read and puts those bytes in a fixed ring.  This avoids
// both a whole-input allocation and concurrent libssh2 calls on one session.
// The ring is intentionally private to this operation: it is a back-pressure
// boundary, not an unbounded queue.
pub const tunnel_buffer_bytes = InputQueueModule.tunnel_buffer_bytes;
pub const tunnel_queue_bytes = InputQueueModule.tunnel_queue_bytes;

pub const TunnelStats = struct {
    /// Bytes accepted by the remote direct-tcpip channel.
    sent: u64 = 0,
    /// Bytes written to the local stdout file.
    received: u64 = 0,
};

pub const TunnelError = error{
    DestinationEmpty,
    DestinationContainsNul,
    DestinationHostTooLong,
    DestinationPortInvalid,
    DirectChannelOpenFailed,
    InputThreadFailed,
    InputReadFailed,
    OutputWriteFailed,
    InputEofNotSent,
    RemoteReadFailed,
    RemoteWriteFailed,
    RemoteDisconnected,
    OutOfMemory,
};

/// Stream local stdin/stdout through a pinned SSH direct-tcpip channel.
///
/// The caller must have authenticated `client` through `connect`, which is the
/// only constructor that can pass the host-key trust root.  No auth material is
/// accepted here or put on the wire as tunnel payload.  The command is
/// direct-only because the daemon protocol has no byte stream for either side.
/// A remote EOF before local stdin EOF is reported as `RemoteDisconnected`; it
/// is never converted into a successful empty answer.
pub fn tunnel(
    client: *Client,
    io: std.Io,
    destination_host: []const u8,
    destination_port: u16,
    input: std.Io.File,
    output: std.Io.File,
) TunnelError!TunnelStats {
    if (destination_host.len == 0) return error.DestinationEmpty;
    if (std.mem.indexOfScalar(u8, destination_host, 0) != null)
        return error.DestinationContainsNul;
    var host_buffer: [256]u8 = undefined;
    const host_z = std.mem.printSentinel(&host_buffer, "{s}", .{destination_host}, 0) catch
        return error.DestinationHostTooLong;
    if (destination_port == 0) return error.DestinationPortInvalid;

    // `direct_tcpip_ex` is the SSH channel's destination request.  The source
    // endpoint is only an informational origin for sshd and must not be used as
    // a second network connection; loopback/port 0 is the conventional value.
    const channel = c.libssh2_channel_direct_tcpip_ex(
        client.session,
        host_z.ptr,
        @intCast(destination_port),
        "127.0.0.1",
        0,
    ) orelse return error.DirectChannelOpenFailed;
    defer _ = c.libssh2_channel_free(channel);

    var queue = InputQueue.init(io);
    var input_thread = std.Thread.spawn(.{}, inputPump, .{ &queue, input }) catch
        return error.InputThreadFailed;
    var joined = false;
    defer {
        if (!joined) {
            queue.requestStop();
            cancelInputRead(&input_thread);
            input_thread.join();
        }
    }

    const was_blocking = c.libssh2_session_get_blocking(client.session) != 0;
    c.libssh2_session_set_blocking(client.session, 0);
    defer c.libssh2_session_set_blocking(client.session, if (was_blocking) 1 else 0);

    var stats: TunnelStats = .{};
    var sent_eof = false;
    var remote_eof = false;
    var input_buffer: [tunnel_buffer_bytes]u8 = undefined;
    var output_buffer: [tunnel_buffer_bytes]u8 = undefined;
    var writer = output.writerStreaming(io, &output_buffer);

    while (true) {
        var progressed = false;

        // Drain at most one contiguous queue segment per iteration.  A large
        // input cannot starve remote output, and the queue's memory stays fixed.
        if (!sent_eof) {
            const queued = queue.peek(&input_buffer);
            if (queued != 0) {
                const n = c.libssh2_channel_write_ex(channel, 0, &input_buffer, queued);
                if (n > 0) {
                    queue.consume(@intCast(n));
                    stats.sent += @intCast(n);
                    progressed = true;
                } else if (n != c.LIBSSH2_ERROR_EAGAIN) {
                    return error.RemoteWriteFailed;
                }
            } else {
                const state = queue.snapshot();
                if (state.failed) return error.InputReadFailed;
                if (state.done) {
                    if (c.libssh2_channel_send_eof(channel) != 0)
                        return error.InputEofNotSent;
                    sent_eof = true;
                    progressed = true;
                }
            }
        }

        // A direct-tcpip channel carries only one normal byte stream.  Read it
        // nonblocking so writes above can keep making progress when the peer is
        // silent, and write each chunk immediately instead of retaining it.
        if (!remote_eof) {
            var remote_buffer: [tunnel_buffer_bytes]u8 = undefined;
            const n = c.libssh2_channel_read_ex(channel, 0, &remote_buffer, remote_buffer.len);
            if (n > 0) {
                writer.interface.writeAll(remote_buffer[0..@intCast(n)]) catch
                    return error.OutputWriteFailed;
                stats.received += @intCast(n);
                progressed = true;
            } else if (n == 0) {
                remote_eof = true;
                progressed = true;
            } else if (n != c.LIBSSH2_ERROR_EAGAIN) {
                return error.RemoteReadFailed;
            }
        }

        if (remote_eof) {
            const state = queue.snapshot();
            if (!sent_eof) return error.RemoteDisconnected;
            if (state.failed) return error.InputReadFailed;
            break;
        }

        if (!progressed)
            std.Io.sleep(io, .{ .nanoseconds = std.time.ns_per_ms }, .awake) catch {};
    }

    writer.interface.flush() catch return error.OutputWriteFailed;
    queue.requestStop();
    cancelInputRead(&input_thread);
    input_thread.join();
    joined = true;
    _ = c.libssh2_channel_close(channel);
    // Restore blocking before these teardown calls: a nonblocking wait returns
    // EAGAIN and would leave libssh2's channel half-open on an otherwise clean
    // tunnel completion.
    c.libssh2_session_set_blocking(client.session, 1);
    _ = c.libssh2_channel_wait_closed(channel);
    return stats;
}

// --- the interactive channel -------------------------------------------------
//
// A pseudo-terminal, which is the one thing `exec` cannot give a human: without
// a pty the remote shell has no job control, no line editing, and every curses
// program refuses to draw. The channel is otherwise an ordinary session channel
// and is opened the same way.

pub const PtyError = error{
    ChannelOpenFailed,
    PtyRequestFailed,
    StartupFailed,
};

/// One read's outcome.
///
/// Named rather than a `?usize` or a negative sentinel: the caller has to tell
/// "nothing has arrived yet" from "the far end is finished", and collapsing them
/// into one value is exactly the mistake that reads a dropped connection as a
/// clean exit.
pub const PtyRead = union(enum) {
    bytes: usize,
    /// No data right now. Not an error.
    again,
    /// The far end closed the stream.
    eof,
    failed,
};

pub const PtyWrite = union(enum) {
    bytes: usize,
    again,
    failed,
};

/// What to start on the far side.
pub const PtyStart = union(enum) {
    /// The user's login shell.
    login_shell,
    /// One command, e.g. `tmux attach -t =t-web`.
    command: []const u8,
};

/// A session channel with a pseudo-terminal on it.
pub const Pty = struct {
    session: *c.LIBSSH2_SESSION,
    channel: *c.LIBSSH2_CHANNEL,

    /// The window changed size. Failure is harmless — the far side simply keeps
    /// the old size — so this reports nothing.
    pub fn resize(p: *Pty, cols: u16, rows: u16) void {
        _ = c.libssh2_channel_request_pty_size_ex(
            p.channel,
            @intCast(cols),
            @intCast(rows),
            0,
            0,
        );
    }

    pub fn read(p: *Pty, out: []u8) PtyRead {
        const n = c.libssh2_channel_read_ex(p.channel, 0, out.ptr, out.len);
        if (n > 0) return .{ .bytes = @intCast(n) };
        if (n == 0) return if (c.libssh2_channel_eof(p.channel) != 0) .eof else .again;
        if (n == c.LIBSSH2_ERROR_EAGAIN) return .again;
        return .failed;
    }

    pub fn write(p: *Pty, bytes: []const u8) PtyWrite {
        const n = c.libssh2_channel_write_ex(p.channel, 0, bytes.ptr, bytes.len);
        if (n > 0) return .{ .bytes = @intCast(n) };
        if (n == c.LIBSSH2_ERROR_EAGAIN) return .again;
        return .failed;
    }

    /// Close and hand back the exit status.
    ///
    /// Blocking is restored first: a nonblocking `wait_closed` only ever returns
    /// EAGAIN and would leave an otherwise clean session half-open. `tunnel`'s
    /// teardown records the same fact for the same reason.
    ///
    /// **And it is given a deadline, because libssh2's default is no deadline
    /// at all.** `libssh2_session_set_timeout(0)` means wait forever, and
    /// `wait_closed` waits for the far side to confirm the channel is closed —
    /// which, when the far side has already gone, is forever. On a real host
    /// that hung the whole process after `logout`, intermittently, according to
    /// whether sshd tore the channel down before we asked it to.
    ///
    /// Two seconds is the whole budget for a courtesy. The exit status we want
    /// arrives in its own packet *before* the close, so a timed-out wait costs
    /// us nothing we were going to read.
    pub fn close(p: *Pty) i32 {
        c.libssh2_session_set_blocking(p.session, 1);
        c.libssh2_session_set_timeout(p.session, teardown_timeout_ms);
        _ = c.libssh2_channel_close(p.channel);
        _ = c.libssh2_channel_wait_closed(p.channel);
        const status = c.libssh2_channel_get_exit_status(p.channel);
        _ = c.libssh2_channel_free(p.channel);
        return status;
    }
};

/// How long any one teardown call may block. See `Pty.close`.
const teardown_timeout_ms: c_long = 2000;

/// Open a session channel carrying a pseudo-terminal.
///
/// The session is put into nonblocking mode and left there: the interactive
/// pump has to keep feeding local input while the far side is silent. Restoring
/// blocking is `Pty.close`'s job.
///
/// `libssh2_channel_request_pty` and `libssh2_channel_shell` are both C macros,
/// which translate-c does not surface, so this calls the underlying `_ex` and
/// `process_startup` entry points directly — as `exec` already does.
pub fn openPty(
    client: *Client,
    term: []const u8,
    cols: u16,
    rows: u16,
    start: PtyStart,
) PtyError!Pty {
    const channel = c.libssh2_channel_open_ex(
        client.session,
        "session",
        "session".len,
        c.LIBSSH2_CHANNEL_WINDOW_DEFAULT,
        c.LIBSSH2_CHANNEL_PACKET_DEFAULT,
        null,
        0,
    ) orelse return error.ChannelOpenFailed;
    errdefer _ = c.libssh2_channel_free(channel);

    if (c.libssh2_channel_request_pty_ex(
        channel,
        term.ptr,
        @intCast(term.len),
        null,
        0,
        @intCast(cols),
        @intCast(rows),
        0,
        0,
    ) != 0) return error.PtyRequestFailed;

    switch (start) {
        .login_shell => if (c.libssh2_channel_process_startup(
            channel,
            "shell",
            "shell".len,
            null,
            0,
        ) != 0) return error.StartupFailed,
        .command => |cmd| if (c.libssh2_channel_process_startup(
            channel,
            "exec",
            "exec".len,
            cmd.ptr,
            @intCast(cmd.len),
        ) != 0) return error.StartupFailed,
    }

    c.libssh2_session_set_blocking(client.session, 0);
    return .{ .session = client.session, .channel = channel };
}

/// Runs one command over a fresh session channel and drains stdout/stderr
/// to completion, **keeping the whole of both**.
///
/// No ceiling, deliberately, and one caller is the reason: `transfer.pullBytes`
/// verifies a SHA-256 over the entire object it downloads, so it must hold the
/// entire object. Everything else on this entry point asks a question with a
/// small answer — a stat, a `command -v`, one 128 KiB range of a file. The
/// command path, where the answer's size is the *user's* choice and there is no
/// upper bound on it at all, goes through `execRetained` instead.
///
/// The session's 30s timeout guards connect/handshake/auth, but a command
/// may legitimately stay silent for many minutes (large table scans,
/// builds). While waiting on command output the timeout is lifted; a dead
/// peer is eventually caught by TCP, the caller's own timeout, or the
/// user interrupting.
pub fn exec(client: *Client, arena: Allocator, command: []const u8) ExecError!ExecResult {
    if (trace_enabled) _ = c.libssh2_trace(client.session, ~@as(c_int, 0));
    const channel = try client.openExec(command);
    defer _ = c.libssh2_channel_free(channel);
    try ChannelInput.sendEof(channel);
    var stdout: Capture = .init(arena, null);
    var stderr: Capture = .init(arena, null);
    return .{
        .exit_code = try client.finishExec(channel, &stdout, &stderr),
        .stdout = try stdout.render(arena),
        .stderr = try stderr.render(arena),
    };
}

fn openExec(client: *Client, command: []const u8) ExecError!*c.LIBSSH2_CHANNEL {
    const channel = c.libssh2_channel_open_ex(
        client.session,
        "session",
        "session".len,
        c.LIBSSH2_CHANNEL_WINDOW_DEFAULT,
        c.LIBSSH2_CHANNEL_PACKET_DEFAULT,
        null,
        0,
    ) orelse return error.ChannelOpenFailed;
    errdefer _ = c.libssh2_channel_free(channel);

    if (c.libssh2_channel_process_startup(
        channel,
        "exec",
        "exec".len,
        command.ptr,
        @intCast(command.len),
    ) != 0) return error.ExecFailed;

    return channel;
}

// --- the input channel -------------------------------------------------------
//
// Local bytes into a remote process's standard input. Streaming from the first
// line rather than retrofitted onto a `[]const u8`: the source is a reader, the
// pump holds no buffer of its own, and nothing here ever knows the total — so
// there is no size at which this stops working and no ceiling to hit quietly.
//
// Two facts about `libssh2_channel_write_ex` shape the whole of it, and both are
// already written down twice in this file (`scpSend`, `scpSendBytes`):
//
//   * a return **smaller than the request is normal**. The channel takes what
//     its window allows and the rest is offered again. Treating it as an error
//     would fail ordinary traffic; treating it as the whole request would file a
//     count for bytes that never left.
//   * a return of **zero is a failure**, not a reason to offer the same bytes
//     forever. That spin is a bug this file has already had.

/// The hex digest of a stream with nothing in it.
///
/// A literal, so the zero value of `Accepted` is already a true statement about
/// zero bytes and a reading taken after a failure that accepted nothing needs no
/// special case. Held against `digest.hex("")` by a gate, so it cannot rot.
pub const empty_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// What the input channel took, and the digest of exactly those bytes.
///
/// An out-parameter rather than part of a return value, for the reason `Moved`
/// is one: the caller needs it precisely on the path where there is no return
/// value. `InputRejected`'s entire content is this number, and a receipt that
/// answered with the source's length instead would be claiming bytes arrived
/// that the channel never took.
///
/// The two fields move together, after every accepted piece, so they are one
/// observation of one set of bytes at every exit from the pump — including the
/// failing ones. A count advanced now and a digest finalised later is how the
/// two come to disagree.
pub const Accepted = struct {
    /// Bytes the channel accepted. Never what was offered.
    bytes: u64 = 0,
    /// Hex SHA-256 of exactly `bytes` bytes of input.
    sha256: [digest.hex_len]u8 = empty_sha256.*,
};

pub const InputError = error{
    /// The local source could not be read to its end. Whatever the channel had
    /// already taken is in `Accepted`, and the remote was never told the input
    /// ended.
    InputSourceUnreadable,
    /// The channel stopped taking bytes before the source was exhausted — it
    /// refused, or it accepted nothing at all. `Accepted` is what it did take.
    InputRejected,
    /// The bytes all went and the end-of-input marker did not. The remote
    /// process is reading a channel that will never close, so this is a failure
    /// and not a completed send.
    InputEofNotSent,
    /// This transport has no third channel to stream into. Not a fallback
    /// point: a command that reads stdin and is handed an immediate EOF
    /// "succeeds" having done nothing, which is the worst available answer.
    InputUnsupported,
};

/// Where accepted input bytes go.
///
/// An interface rather than the channel directly, because the channel is the one
/// part of this that no test can reach: there is no server to open one against.
/// Everything above the sink — the short-write loop, the refusal of a zero
/// accept, the digest of what was taken, the end-of-input marker — is driven
/// through a stand-in sink instead of reviewed.
pub const InputSink = struct {
    context: *anyopaque,
    /// Offers bytes; answers how many were **accepted**, which may be fewer.
    /// Zero is not this function's decision to make — see `pumpInput`.
    on_offer: *const fn (context: *anyopaque, bytes: []const u8) InputError!usize,
    /// Tells the far side the input has ended. Called once, after the last
    /// accepted byte, and never on a failing path.
    on_end: *const fn (context: *anyopaque) InputError!void,

    pub fn offer(self: InputSink, bytes: []const u8) InputError!usize {
        return self.on_offer(self.context, bytes);
    }

    pub fn end(self: InputSink) InputError!void {
        return self.on_end(self.context);
    }
};

/// Streams `source` into `sink`, recording exactly what was accepted.
///
/// No buffer of its own: it peeks at the reader's window and tosses what the
/// sink took, so the peak is the window the caller chose and does not move with
/// the length of the input. No allocator either, which is the strongest form of
/// that claim available — there is nowhere for a proportional allocation to
/// live.
///
/// **The end-of-input marker is the pump's, and only on success.** A remote
/// process reads until EOF, so failing to send it leaves that process waiting
/// for bytes that will never come. Sending it after a rejected write would be
/// worse: it would hand the remote a truncated input that looks complete, and
/// the command would act on a prefix believing it had the whole thing.
pub fn pumpInput(source: *std.Io.Reader, sink: InputSink, taken: *Accepted) InputError!void {
    // Written before anything can fail, so a caller reading it after an error is
    // reading this call's numbers and not the last call's.
    taken.* = .{};
    var running: digest.Running = .init();

    while (true) {
        const chunk = source.peekGreedy(1) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return error.InputSourceUnreadable,
        };
        var offset: usize = 0;
        while (offset < chunk.len) {
            const n = try sink.offer(chunk[offset..]);
            // Held here rather than in each sink, so no sink can spin by
            // forgetting it.
            if (n == 0) return error.InputRejected;
            std.debug.assert(n <= chunk.len - offset);
            running.update(chunk[offset..][0..n]);
            offset += n;
            taken.bytes += n;
            _ = running.peekHex(&taken.sha256);
        }
        source.toss(chunk.len);
    }

    try sink.end();
}

pub fn sendInput(input: ?InputStream, sink: InputSink) InputError!void {
    if (input) |in| return pumpInput(in.source, sink, in.accepted);
    // Commands that read to EOF must also finish when the caller supplied no input.
    try sink.end();
}

/// The libssh2 side of `InputSink`.
const ChannelInput = struct {
    channel: *c.LIBSSH2_CHANNEL,

    fn offer(context: *anyopaque, bytes: []const u8) InputError!usize {
        const self: *ChannelInput = @ptrCast(@alignCast(context));
        const n = c.libssh2_channel_write_ex(self.channel, 0, bytes.ptr, bytes.len);
        // Negative is the channel's failure. Zero is not judged here: the pump
        // owns that rule for every sink at once.
        if (n < 0) return error.InputRejected;
        return @intCast(n);
    }

    fn end(context: *anyopaque) InputError!void {
        const self: *ChannelInput = @ptrCast(@alignCast(context));
        return sendEof(self.channel);
    }

    fn sendEof(channel: *c.LIBSSH2_CHANNEL) error{InputEofNotSent}!void {
        if (c.libssh2_channel_send_eof(channel) != 0) return error.InputEofNotSent;
    }

    fn sink(self: *ChannelInput) InputSink {
        return .{ .context = self, .on_offer = offer, .on_end = end };
    }
};

/// Runs a command under a ceiling on what is kept from its output, optionally
/// streaming `input` to its standard input first. The channel is 8-bit clean, so
/// arbitrary binary goes through unchanged in both directions — no base64, no
/// shell quoting of the payload.
///
/// `input.accepted` is filled whether this succeeds or fails, and it is what the
/// receipt records: the count the channel accepted and the digest of those same
/// bytes. `output` is likewise filled on every path, including the failing ones,
/// so a caller reading it after an error is reading this call's numbers rather
/// than the last call's — and it carries the whole truth about the output even
/// though only the ends of it survive. See `Capture`.
///
/// Optional input rather than a second function: this and a no-input variant
/// differ in the two lines that pump, and in fifty identical ones. `runCommand`
/// makes the same choice for the same reason, and one function needs no gate
/// holding two copies of the drain against each other.
///
/// The 30s session timeout stays armed while the input flows: input should move
/// continuously, so a 30s stall means the channel is wedged (an intermittent
/// libssh2 blocking-read issue under bulk traffic) and the caller retries rather
/// than hanging forever. It is lifted only for the drain, where a command may
/// legitimately stay silent for minutes, and restored *before* channel teardown
/// so a slow close cannot wedge the next exec on the pooled connection. The
/// stdin path used to restore it on a `defer` instead, i.e. after teardown; two
/// orderings existed because two functions did, and this is the one with the
/// reason written beside it.
pub fn execRetained(
    client: *Client,
    arena: Allocator,
    command: []const u8,
    input: ?InputStream,
    output: *Retained,
) (ExecError || InputError)!ExecResult {
    var stdout: Capture = .init(arena, output_ceiling);
    var stderr: Capture = .init(arena, output_ceiling);
    defer output.* = .{ .stdout = stdout.passed(), .stderr = stderr.passed() };
    return .{
        .exit_code = try client.execTo(command, input, &stdout, &stderr),
        .stdout = try stdout.render(arena),
        .stderr = try stderr.render(arena),
    };
}

pub fn execTo(client: *Client, command: []const u8, input: ?InputStream, stdout: anytype, stderr: ?*Capture) (ExecError || InputError)!i32 {
    const channel = try client.openExec(command);
    defer _ = c.libssh2_channel_free(channel);
    var sink: ChannelInput = .{ .channel = channel };
    try sendInput(input, sink.sink());
    return client.finishExec(channel, stdout, stderr);
}

fn finishExec(client: *Client, channel: *c.LIBSSH2_CHANNEL, stdout: anytype, stderr: ?*Capture) ExecError!i32 {
    c.libssh2_session_set_timeout(client.session, 0);
    const drain_result = drainBoth(channel, stdout, stderr);
    // Restore the timeout before teardown, including after a failed read.
    c.libssh2_session_set_timeout(client.session, 30_000);
    try drain_result;

    _ = c.libssh2_channel_close(channel);
    _ = c.libssh2_channel_wait_closed(channel);

    return c.libssh2_channel_get_exit_status(channel);
}

/// Interleaved blocking drain of stdout+stderr until channel EOF. Reading
/// one stream to EOF before the other can deadlock — libssh2's per-channel
/// receive window is shared, so draining both keeps it moving.
///
/// The reads are a fixed `read_bytes` and the captures bound what they keep, so
/// this loop's own cost does not move with the size of the output. What libssh2
/// does under bulk traffic is a separate matter: beyond a few hundred KiB its
/// blocking reader can still wedge on window bookkeeping, which is why
/// `core/transfer.zig` asks for one bounded range at a time rather than relying
/// on a ceiling here.
fn drainBoth(
    channel: *c.LIBSSH2_CHANNEL,
    out: anytype,
    err: ?*Capture,
) ExecError!void {
    var buffer: [read_bytes]u8 = undefined;
    var out_eof = false;
    var err_eof = false;
    while (!out_eof or !err_eof) {
        // Read stdout greedily first; only poll stderr once stdout is
        // drained (or the channel signals EOF) so an idle stderr never
        // stalls the loop, and each iteration moves as much as possible.
        if (!out_eof) {
            const no = c.libssh2_channel_read_ex(channel, 0, &buffer, buffer.len);
            if (no > 0) {
                try out.push(buffer[0..@intCast(no)]);
                continue; // keep pulling stdout while it flows
            } else if (no == 0) {
                out_eof = true;
            } else if (no != c.LIBSSH2_ERROR_EAGAIN) {
                return error.ReadFailed;
            }
        }
        if (!err_eof) {
            const ne = c.libssh2_channel_read_ex(channel, c.SSH_EXTENDED_DATA_STDERR, &buffer, buffer.len);
            if (ne > 0) {
                if (err) |capture| try capture.push(buffer[0..@intCast(ne)]);
            } else {
                err_eof = true; // 0 (EOF) or error: stop reading stderr
            }
        }
    }
}

// --- the output ceiling ------------------------------------------------------
//
// A command's output has no upper bound. `drainBoth` used to append every byte
// of it into an `ArrayList` on the arena, so a command that printed ten
// gigabytes cost ten gigabytes of local memory. What follows bounds that, and
// the shape it bounds it into is decided by the supervisor's markers rather than
// chosen for elegance.
//
// `supervisor.wrapShell` puts an identity line **first** on stdout and an exit
// line **last**, with the command's own output between them, and
// `supervisor.parseShell` needs both. So:
//
//   * a head-only cap loses the exit marker, and every large-output command
//     settles `indeterminate` — a working command turned into an unknown
//     outcome, which is far worse than the memory it saved;
//   * a tail-only cap loses the start marker, and the attempt loses the
//     pid/pgid it would be reconciled by.
//
// Retention therefore keeps **both ends and drops the middle**. The tail is a
// ring, which is what makes it independent of where the reads happened to fall:
// it holds the last `tail` bytes of the stream whether or not a 256 KiB read
// stopped in the middle of the exit-marker line.
//
// Two things are true of every byte regardless of whether it was kept. It is
// **counted**, and it is **hashed**. That is the load-bearing idea here: the
// receipt can prove exactly what came out of a command whose middle the caller
// never sees, so a truncated run is still an auditable one.
//
// The digest is of the stream **as it arrived on the channel**, supervision
// markers included. Not a compromise: nothing can know which line is the exit
// marker until it has seen the whole stream, and a digest taken incrementally
// must therefore be taken before parsing. Shell mode already declares
// `binary_framing = false` for precisely this reason — the stream it produces is
// annotated and is not the command's bytes — so hashing what arrived is the only
// honest reading available, and it is the one the ledger stores.

/// The read size `drainBoth` uses, and the unit a transport that hands its reply
/// over whole is treated as having handed it over in. `pub` so a harness can
/// reproduce a read boundary falling inside the exit marker.
pub const read_bytes = 256 * 1024;

/// How much of a stream survives: the first `head` bytes and the last `tail`.
pub const Ceiling = struct {
    head: usize,
    tail: usize,

    pub fn total(self: Ceiling) usize {
        return self.head + self.tail;
    }
};

/// The ceiling on a command's output.
///
/// 1 MiB, split evenly, and each half of the split is doing something:
///
///   * The **head** carries the start-marker line, so the attempt keeps its
///     pid/pgid identity no matter how much followed it.
///   * The **tail** carries the exit-marker line, so the outcome is still known.
///     `execution.exit_marker_max_line` holds a compile-time floor under it —
///     losing that line is the one truncation that would change a command's
///     answer rather than merely shortening it.
///
/// The size is 1 MiB for three reasons. It is the same order as the daemon
/// transport's own reply frame (`daemon/Client.roundTrip` reads through a 1 MiB
/// buffer), so the two transports agree about what counts as a large output
/// rather than one truncating what the other refuses. It is four times
/// `read_bytes`, so the ring is never smaller than a single read and the
/// straddle case has margin rather than exact arithmetic. And a megabyte of text
/// is ten to fifteen thousand lines — more than any operator or agent reads in
/// full, and more than any command this tree issues through `runCommand`
/// produces.
pub const output_ceiling: Ceiling = .{ .head = 512 * 1024, .tail = 512 * 1024 };

comptime {
    // The ring holds the last `tail` bytes whatever the read boundaries were,
    // but only if it is at least as big as one read — otherwise a single read
    // overwrites it entirely and the margin above is a claim rather than a fact.
    std.debug.assert(output_ceiling.tail >= read_bytes);
    std.debug.assert(output_ceiling.head >= read_bytes);
}

/// The line `render` writes where the middle went.
///
/// In the stream itself, and not only beside it. A caller that pipes stdout to a
/// parser never sees a note on stderr or a field in a JSON envelope it did not
/// ask for, and an agent parsing output whose middle silently vanished draws a
/// wrong conclusion and never learns that it did. This is the one place a
/// truncated stream cannot be mistaken for a complete one.
pub const gap_marker = "__TERMINUS_OUTPUT_TRUNCATED__";

/// The gap line, at its widest.
///
/// A constant, so the whole retained rendering is a constant-size allocation:
/// without it a run's peak would move by the decimal width of its own byte
/// counts, and "the cost does not depend on the size of the output" would be
/// true only to within a few characters. Derived from the format string itself at
/// its maximum arguments, so it cannot drift from the line it bounds.
pub const gap_line_max = std.fmt.comptimePrint(gap_line_format, .{
    std.math.maxInt(u64),
    std.math.maxInt(u64),
    std.math.maxInt(usize),
    std.math.maxInt(usize),
    std.math.maxInt(u64),
    &@as([digest.hex_len]u8, @splat('f')),
}).len;

const gap_line_format = "\n" ++ gap_marker ++
    " dropped={d} of {d} byte(s), keeping the first {d} and the last {d}; sha256 of all {d} is {s}\n";

/// What passed through one output stream, and whether all of it was kept.
///
/// The output counterpart of `Accepted`, and the same three-way discipline: the
/// count is of everything that passed rather than of what was retained, the
/// digest is of exactly those bytes, and `truncated` says whether the two can
/// differ. A receipt whose `bytes` reported the retained amount would describe a
/// 10 GiB run and a 1 MiB run identically.
pub const Passed = struct {
    /// Every byte that came off the channel, kept or dropped.
    bytes: u64 = 0,
    /// Hex SHA-256 of exactly `bytes` bytes, markers included.
    sha256: [digest.hex_len]u8 = empty_sha256.*,
    /// Whether the middle was dropped.
    truncated: bool = false,
};

/// Both output streams of one command.
pub const Retained = struct {
    stdout: Passed = .{},
    stderr: Passed = .{},
};

/// Local bytes for a command's standard input, and where the count of what the
/// channel accepted lands.
///
/// The two travel together because a caller that has one always has the other:
/// `accepted` is the only thing it learns about a rejected input, so a source
/// without somewhere to report its acceptance is a source whose failure is
/// unreportable.
pub const InputStream = struct {
    source: *std.Io.Reader,
    accepted: *Accepted,
};

/// One stream being drained under a ceiling.
///
/// `null` for the ceiling keeps the whole stream, which is `exec`'s contract and
/// one caller's requirement rather than a default: see `exec`.
///
/// Nothing is allocated until bytes arrive, and the ring is not allocated until
/// the head has filled — so `echo hi` costs three bytes and ten gigabytes costs
/// `Ceiling.total()`. Both are constants; neither moves with the output.
pub const Capture = struct {
    arena: Allocator,
    ceiling: ?Ceiling,
    /// The first `ceiling.head` bytes. With no ceiling, the whole stream.
    head: std.ArrayList(u8) = .empty,
    /// The last `ceiling.tail` bytes, as a ring: `ring_len` bytes starting at
    /// `ring_at` and wrapping. Allocated on the first byte that outlives the
    /// head.
    ring: []u8 = &.{},
    ring_at: usize = 0,
    ring_len: usize = 0,
    /// Bytes that passed and were kept by neither end.
    dropped: u64 = 0,
    /// Bytes that passed, kept or not.
    total: u64 = 0,
    running: digest.Running,

    pub fn init(arena: Allocator, ceiling: ?Ceiling) Capture {
        return .{ .arena = arena, .ceiling = ceiling, .running = .init() };
    }

    /// Takes one read's worth of stream.
    pub fn push(self: *Capture, chunk: []const u8) Allocator.Error!void {
        // No ceiling, no accounting. The caller is being handed every byte and
        // can hash them itself if it wants them hashed — and hashing here would
        // put a second SHA-256 pass over every byte of every file transfer,
        // which is the caller `exec` exists to serve.
        const ceiling = self.ceiling orelse
            return self.head.appendSlice(self.arena, chunk);

        // Counted and hashed before anything is retained or discarded, so the
        // two cannot disagree about which bytes passed.
        self.running.update(chunk);
        self.total += chunk.len;

        var rest = chunk;
        if (self.head.items.len < ceiling.head) {
            const n = @min(ceiling.head - self.head.items.len, rest.len);
            try self.head.appendSlice(self.arena, rest[0..n]);
            rest = rest[n..];
        }
        if (rest.len == 0) return;
        if (self.ring.len == 0) {
            if (ceiling.tail == 0) {
                self.dropped += rest.len;
                return;
            }
            self.ring = try self.arena.alloc(u8, ceiling.tail);
        }

        // A chunk at least as large as the ring replaces it whole: only its own
        // last `ring.len` bytes can survive, and everything they displaced —
        // whatever the ring held, plus the front of this chunk — is dropped.
        if (rest.len >= self.ring.len) {
            self.dropped += self.ring_len + (rest.len - self.ring.len);
            @memcpy(self.ring, rest[rest.len - self.ring.len ..]);
            self.ring_at = 0;
            self.ring_len = self.ring.len;
            return;
        }

        const free = self.ring.len - self.ring_len;
        if (rest.len > free) {
            const evicted = rest.len - free;
            self.ring_at = (self.ring_at + evicted) % self.ring.len;
            self.ring_len -= evicted;
            self.dropped += evicted;
        }
        // Into at most two spans, so the cost is the chunk and not its bytes.
        var at = (self.ring_at + self.ring_len) % self.ring.len;
        while (rest.len > 0) {
            const n = @min(self.ring.len - at, rest.len);
            @memcpy(self.ring[at..][0..n], rest[0..n]);
            self.ring_len += n;
            at = (at + n) % self.ring.len;
            rest = rest[n..];
        }
    }

    /// What passed, for the receipt. Valid at any point in the stream.
    ///
    /// Only a bounded capture has an answer: an unbounded one keeps everything
    /// and takes no digest, so asking it would report a count of zero and the
    /// digest of nothing as though they were observations.
    pub fn passed(self: *const Capture) Passed {
        std.debug.assert(self.ceiling != null);
        var out: Passed = .{ .bytes = self.total, .truncated = self.dropped > 0 };
        _ = self.running.peekHex(&out.sha256);
        return out;
    }

    /// The retained bytes in stream order, with the gap named where the middle
    /// went.
    ///
    /// A stream that fitted under the ceiling renders byte-for-byte as it
    /// arrived, with no marker anywhere in it — so the marker's presence means
    /// bytes are missing and its absence means none are.
    ///
    /// The allocation is `head + gap_line_max + tail` whatever the stream was,
    /// and the returned slice is a prefix of it. Sizing it to the gap line's
    /// actual width would make a run's peak move by the number of digits in its
    /// own byte count, which is a small dependency on the size of the output but
    /// is still one.
    pub fn render(self: *const Capture, arena: Allocator) Allocator.Error![]u8 {
        if (self.ring_len == 0 and self.dropped == 0) return self.head.items;

        var gap_buf: [gap_line_max]u8 = undefined;
        const gap: []const u8 = if (self.dropped == 0) "" else self.gapLine(&gap_buf);
        const out = try arena.alloc(u8, self.head.items.len + gap_line_max + self.ring_len);
        @memcpy(out[0..self.head.items.len], self.head.items);
        @memcpy(out[self.head.items.len..][0..gap.len], gap);

        const tail = out[self.head.items.len + gap.len ..][0..self.ring_len];
        const first = @min(self.ring.len - self.ring_at, self.ring_len);
        @memcpy(tail[0..first], self.ring[self.ring_at..][0..first]);
        @memcpy(tail[first..], self.ring[0 .. self.ring_len - first]);
        return out[0 .. self.head.items.len + gap.len + self.ring_len];
    }

    /// Its own line, on both sides, so it cannot merge with a line of real
    /// output and cannot be read as one. Carries the digest of the whole stream:
    /// a caller holding nothing but this stdout can still check it against the
    /// receipt.
    ///
    /// Written into the caller's buffer rather than allocated, for the reason
    /// `digest.hex` is: the buffer is a compile-time constant and the allocation
    /// it would otherwise make is inside the one path whose whole point is that
    /// its cost is fixed.
    fn gapLine(self: *const Capture, out: *[gap_line_max]u8) []const u8 {
        var sha: [digest.hex_len]u8 = undefined;
        _ = self.running.peekHex(&sha);
        return std.fmt.bufPrint(out, gap_line_format, .{
            self.dropped,
            self.total,
            self.head.items.len,
            self.ring_len,
            self.total,
            sha[0..],
        }) catch unreachable; // `gap_line_max` is this format at its widest.
    }
};

/// Applies the ceiling to output a transport handed over whole.
///
/// Two callers need it. The daemon protocol frames a reply as one message, so
/// `daemon/Client.exec` is already holding every byte by the time anything can
/// look at it; and `Scripted` replays a fixture. Neither gets a smaller peak out
/// of this — what it buys is that the receipt's three numbers mean the same
/// thing on every transport, and that a caller's stdout is bounded and its gap
/// marked whichever transport served it.
///
/// `pieces` is the size of the handovers the bytes are fed in. The daemon passes
/// its whole reply, because that is what actually happened; a harness passes
/// `read_bytes` to reproduce the channel's own boundaries.
pub fn retain(
    arena: Allocator,
    result: ExecResult,
    output: *Retained,
    pieces: usize,
) Allocator.Error!ExecResult {
    output.* = .{};
    var stdout: Capture = .init(arena, output_ceiling);
    var stderr: Capture = .init(arena, output_ceiling);
    try feed(&stdout, result.stdout, pieces);
    try feed(&stderr, result.stderr, pieces);
    output.stdout = stdout.passed();
    output.stderr = stderr.passed();
    return .{
        .exit_code = result.exit_code,
        .stdout = try stdout.render(arena),
        .stderr = try stderr.render(arena),
    };
}

pub fn feed(capture: anytype, bytes: []const u8, pieces: usize) Allocator.Error!void {
    const step = @max(pieces, 1);
    var rest = bytes;
    while (rest.len > 0) {
        const n = @min(step, rest.len);
        try capture.push(rest[0..n]);
        rest = rest[n..];
    }
}

// --- Streaming file transfer over SCP ----------------------------------------
//
// Three properties hold across every function below, and each one replaces a
// pseudo-success this section used to report.
//
// **A short transfer is an error, never a byte count.** `libssh2_scp_send64` is
// told the length before the first byte goes out, so a send that stops early
// desynchronises the protocol and leaves a remote file that is not the one we
// described — and `scpSend` used to `break` out of the loop and `return sent`,
// which a caller reads as "this many bytes, successfully". A recv that stops
// early leaves fewer bytes than the remote's own stat announced, and both
// `scpRecv` and `scpRecvBytes` reported that the same way. What was expected and
// what arrived travel out through `moved`, because an error set cannot carry two
// numbers and the caller has to print both.
//
// **A recv writes where the caller stages, never at its destination.**
// `CreateFileOptions.truncate` defaults to true, so `createFile` on a
// destination destroys the file already there before a single byte has arrived —
// a pull that then fails halfway has already taken away what the operator had.
// The parameter is named `partial_path` for that reason and the only in-tree
// caller hands it a staging path beside the destination; the rename that
// publishes it is the driver's, and it happens after the digests agree.
//
// **Every chunk is offered to the caller before the next one is asked for.**
// That is how a driver hashes what it is moving and advances a durable offset
// without the bytes ever being held twice: `Observer` sees the transfer's own
// buffer, so the peak stays at the buffer size no matter how large the file is.

pub const TransferError = error{
    ChannelOpenFailed,
    ReadFailed,
    WriteFailed,
    LocalFileFailed,
    /// Fewer bytes left this machine than the SCP header promised the remote.
    /// The remote file is not the file we described, so this is a failure and
    /// not a smaller success. See `Moved` for the two numbers.
    ShortSend,
    /// Fewer bytes arrived than the remote's own stat announced. See `Moved`.
    ShortReceive,
    /// The caller's per-chunk observer refused, so the transfer stopped. Its
    /// own reason is in its own context — see `ChunkError`.
    ObserverFailed,
};

/// What a transfer moved, against what it was promised.
///
/// An out-parameter rather than part of the return value, because the caller
/// needs it on precisely the path where there is no return value: `ShortSend`
/// and `ShortReceive` are the two errors whose entire content is these two
/// numbers. Written before anything in the call can fail, so a caller reading it
/// after an error is reading this call's numbers rather than the last call's.
pub const Moved = struct {
    expected: u64 = 0,
    arrived: u64 = 0,
};

/// The one thing an observer may refuse with.
///
/// One member on purpose. An observer's real failure is its own — a ledger
/// write, a disk write, a digest that disagreed — and it belongs in the
/// observer's own context where it still has a type. Funnelling it through here
/// would make every primitive in this section return `anyerror` and would put
/// the ledger's error set inside the SSH layer's.
pub const ChunkError = error{ObserverFailed};

/// Called with each chunk as it moves, before the next one is asked for.
pub const Observer = struct {
    context: *anyopaque,
    /// `chunk` is the transfer's own buffer and is valid only for this call.
    /// `moved` is the running total *including* this chunk.
    on_chunk: *const fn (context: *anyopaque, chunk: []const u8, moved: u64, total: u64) ChunkError!void,

    /// Offers one chunk. `pub` because both backends call it: the exec-channel
    /// transfer in `core/transfer.zig` holds the same contract, so a driver
    /// hashes and records progress identically whichever one moved the bytes.
    pub fn offer(self: Observer, chunk: []const u8, moved: u64, total: u64) ChunkError!void {
        return self.on_chunk(self.context, chunk, moved, total);
    }
};

/// The streaming window, in both directions. Bounded and constant: this is the
/// number that makes a transfer's peak memory independent of the file's size.
pub const chunk_bytes = 1 << 20;

/// A binary exec session keeps stderr outside the byte stream. The ordinary
/// exec APIs capture output and cannot carry a file of unbounded size.
pub const FileChannel = struct {
    handle: *c.LIBSSH2_CHANNEL,

    pub fn deinit(self: FileChannel) void {
        _ = c.libssh2_channel_free(self.handle);
    }

    pub fn read(self: FileChannel, bytes: []u8) ExecError!usize {
        const n = c.libssh2_channel_read_ex(self.handle, 0, bytes.ptr, bytes.len);
        if (n < 0) return error.ReadFailed;
        return @intCast(n);
    }

    pub fn writeAll(self: FileChannel, bytes: []const u8) error{WriteFailed}!void {
        var written: usize = 0;
        while (written < bytes.len) {
            const n = c.libssh2_channel_write_ex(self.handle, 0, bytes.ptr + written, bytes.len - written);
            if (n <= 0) return error.WriteFailed;
            written += @intCast(n);
        }
    }

    pub fn endInput(self: FileChannel) ExecError!void {
        try ChannelInput.sendEof(self.handle);
    }

    pub fn finish(self: FileChannel) ExecError!c_int {
        if (c.libssh2_channel_wait_eof(self.handle) != 0 or
            c.libssh2_channel_close(self.handle) != 0) return error.ExecFailed;
        return c.libssh2_channel_get_exit_status(self.handle);
    }
};

pub fn openFileChannel(client: *Client, command: []const u8) ExecError!FileChannel {
    const handle = try client.openExec(command);
    errdefer _ = c.libssh2_channel_free(handle);
    if (c.libssh2_channel_handle_extended_data2(handle, c.LIBSSH2_CHANNEL_EXTENDED_DATA_IGNORE) != 0)
        return error.ExecFailed;
    return .{ .handle = handle };
}

/// Uploads a local file over SCP in constant memory. `mode` is the remote
/// permission bits (e.g. 0o644).
///
/// `observer` sees every chunk as it goes out, which is what lets a driver hash
/// the bytes it is sending and record a durable offset behind them without ever
/// holding the file.
pub fn scpSend(
    client: *Client,
    io: std.Io,
    local_path: []const u8,
    remote_path: [:0]const u8,
    mode: c_int,
    observer: ?Observer,
    moved: *Moved,
) TransferError!u64 {
    moved.* = .{};
    const cwd = std.Io.Dir.cwd();
    const file = cwd.openFile(io, local_path, .{}) catch return error.LocalFileFailed;
    defer file.close(io);
    const total = file.length(io) catch return error.LocalFileFailed;
    moved.expected = total;

    const channel = c.libssh2_scp_send64(
        client.session,
        remote_path.ptr,
        mode,
        @intCast(total),
        0,
        0,
    ) orelse return error.ChannelOpenFailed;
    defer _ = c.libssh2_channel_free(channel);

    var read_buffer: [chunk_bytes]u8 = undefined;
    var reader = file.reader(io, &read_buffer);
    var sent: u64 = 0;
    while (sent < total) {
        const available = reader.interface.peekGreedy(1) catch |err| switch (err) {
            // The file ended before the length we already put in the SCP
            // header. The remote is waiting for bytes that do not exist, so
            // this is a short send and the caller is told both numbers.
            error.EndOfStream => {
                moved.arrived = sent;
                return error.ShortSend;
            },
            else => return error.LocalFileFailed,
        };
        // Clamped: a file that grew under us must not be sent past the length
        // the header promised, which the remote would read as the next file.
        const chunk = available[0..@min(available.len, @as(usize, @intCast(total - sent)))];
        // libssh2 may accept fewer bytes than offered; loop per chunk. A
        // non-positive return is a failure and not a reason to offer the same
        // bytes forever — zero used to spin here.
        var offset: usize = 0;
        while (offset < chunk.len) {
            const n = c.libssh2_channel_write_ex(channel, 0, chunk.ptr + offset, chunk.len - offset);
            if (n <= 0) return error.WriteFailed;
            offset += @intCast(n);
        }
        reader.interface.toss(chunk.len);
        sent += chunk.len;
        moved.arrived = sent;
        if (observer) |o| try o.offer(chunk, sent, total);
    }

    _ = c.libssh2_channel_send_eof(channel);
    _ = c.libssh2_channel_wait_eof(channel);
    _ = c.libssh2_channel_close(channel);
    _ = c.libssh2_channel_wait_closed(channel);
    return sent;
}

/// Uploads an in-memory buffer over SCP. Large callers use `scpSend`.
///
/// Cannot under-send: the loop only leaves at `offset == data.len`. What it
/// could do was spin forever on a zero-length write, which is now a failure.
pub fn scpSendBytes(
    client: *Client,
    io: std.Io,
    data: []const u8,
    remote_path: [:0]const u8,
    mode: c_int,
) TransferError!u64 {
    _ = io;
    const channel = c.libssh2_scp_send64(
        client.session,
        remote_path.ptr,
        mode,
        @intCast(data.len),
        0,
        0,
    ) orelse return error.ChannelOpenFailed;
    defer _ = c.libssh2_channel_free(channel);

    var offset: usize = 0;
    while (offset < data.len) {
        const n = c.libssh2_channel_write_ex(channel, 0, data.ptr + offset, data.len - offset);
        if (n <= 0) return error.WriteFailed;
        offset += @intCast(n);
    }
    _ = c.libssh2_channel_send_eof(channel);
    _ = c.libssh2_channel_wait_eof(channel);
    _ = c.libssh2_channel_close(channel);
    _ = c.libssh2_channel_wait_closed(channel);
    return data.len;
}

/// Downloads a remote file over SCP into memory. Large callers use `scpRecv`.
///
/// A truncated download used to come back as `data[0..received]` — a shorter
/// slice, which a caller reads as a shorter file. It is `ShortReceive` now, for
/// the same reason `scpRecv`'s is.
///
/// No `moved` out-parameter, unlike the two streaming primitives, and the
/// Kept for bounded protocol objects; directory sync deliberately stages to a
/// file so archive size cannot become process memory.
pub fn scpRecvBytes(
    client: *Client,
    io: std.Io,
    arena: Allocator,
    remote_path: [:0]const u8,
) (TransferError || Allocator.Error)![]u8 {
    _ = io;
    var size: c.libssh2_int64_t = 0;
    const channel = c.terminus_scp_recv(client.session, remote_path.ptr, &size) orelse
        return error.ChannelOpenFailed;
    defer _ = c.libssh2_channel_free(channel);
    const total: u64 = @intCast(@max(size, 0));

    const data = try arena.alloc(u8, total);
    var received: usize = 0;
    while (received < total) {
        const n = c.libssh2_channel_read_ex(channel, 0, data.ptr + received, total - received);
        if (n < 0) return error.ReadFailed;
        if (n == 0) return error.ShortReceive;
        received += @intCast(n);
    }
    return data[0..received];
}

/// Downloads a remote file over SCP into `partial_path`, in constant memory.
///
/// **`partial_path` must be a staging path, never the caller's destination.**
/// The file is created with the default `truncate = true`, so a destination
/// handed here is emptied before a byte has arrived and a transfer that then
/// fails has already destroyed what was there. Publishing is the driver's job
/// and happens by rename, after the digests agree.
pub fn scpRecv(
    client: *Client,
    io: std.Io,
    remote_path: [:0]const u8,
    partial_path: []const u8,
    observer: ?Observer,
    moved: *Moved,
) TransferError!u64 {
    moved.* = .{};
    var size: c.libssh2_int64_t = 0;
    const channel = c.terminus_scp_recv(client.session, remote_path.ptr, &size) orelse
        return error.ChannelOpenFailed;
    defer _ = c.libssh2_channel_free(channel);
    const total: u64 = @intCast(@max(size, 0));
    moved.expected = total;

    const cwd = std.Io.Dir.cwd();
    const file = cwd.createFile(io, partial_path, .{}) catch return error.LocalFileFailed;
    defer file.close(io);
    var write_buffer: [chunk_bytes]u8 = undefined;
    var writer = file.writerStreaming(io, &write_buffer);

    var buffer: [chunk_bytes]u8 = undefined;
    var received: u64 = 0;
    while (received < total) {
        const want: usize = @intCast(@min(buffer.len, total - received));
        const n = c.libssh2_channel_read_ex(channel, 0, &buffer, want);
        if (n < 0) return error.ReadFailed;
        // The channel closed before the length the remote's own stat
        // announced. The staged partial is short, so this is a failure — it
        // used to be a smaller return value.
        if (n == 0) {
            writer.interface.flush() catch {};
            moved.arrived = received;
            return error.ShortReceive;
        }
        const chunk = buffer[0..@intCast(n)];
        writer.interface.writeAll(chunk) catch return error.LocalFileFailed;
        received += chunk.len;
        moved.arrived = received;
        if (observer) |o| try o.offer(chunk, received, total);
    }
    writer.interface.flush() catch return error.LocalFileFailed;
    return received;
}

/// getaddrinfo + socket + connect, trying each resolved address.
fn tcpConnect(host: []const u8, port: u16) ConnectError!c.libssh2_socket_t {
    var host_buf: [256]u8 = undefined;
    if (host.len >= host_buf.len) return error.HostNameTooLong;
    const host_z = std.mem.printSentinel(&host_buf, "{s}", .{host}, 0) catch unreachable;
    var port_buf: [8]u8 = undefined;
    const port_z = std.mem.printSentinel(&port_buf, "{d}", .{port}, 0) catch unreachable;

    const hints: c.addrinfo = .{
        .ai_family = c.AF_UNSPEC,
        .ai_socktype = c.SOCK_STREAM,
        .ai_protocol = c.IPPROTO_TCP,
    };
    var info: [*c]c.addrinfo = null;
    if (c.getaddrinfo(host_z.ptr, port_z.ptr, &hints, &info) != 0)
        return error.HostNotFound;
    defer c.freeaddrinfo(info);

    var it = info;
    while (it != null) : (it = it.*.ai_next) {
        const socket = c.socket(it.*.ai_family, it.*.ai_socktype, it.*.ai_protocol);
        if (socket == c.LIBSSH2_INVALID_SOCKET) continue;
        if (c.connect(socket, it.*.ai_addr, @intCast(it.*.ai_addrlen)) == 0) {
            tuneSocket(socket);
            return socket;
        }
        closeSocket(socket);
    }
    return error.ConnectFailed;
}

fn closeSocket(socket: c.libssh2_socket_t) void {
    if (builtin.os.tag == .windows) _ = c.closesocket(socket) else _ = c.close(socket);
}

/// TCP_NODELAY + large SO_RCVBUF. Without NODELAY, libssh2's small
/// request writes interleave with reads under Nagle + delayed-ACK, adding
/// ~40-200 ms per round trip — which turns a many-packet bulk transfer
/// into minutes. A big receive buffer lets the kernel pull whole windows.
fn tuneSocket(socket: c.libssh2_socket_t) void {
    // IPPROTO_TCP = 6 and TCP_NODELAY = 1 everywhere. SOL_SOCKET/SO_RCVBUF are
    // 0xffff/0x1002 on Winsock and macOS, 1/8 on Linux (translate-c can't
    // render the Winsock macros, so all four are spelled out).
    const sol_socket: c_int, const so_rcvbuf: c_int = switch (builtin.os.tag) {
        .linux => .{ 1, 8 },
        else => .{ 0xffff, 0x1002 },
    };
    var one: c_int = 1;
    _ = c.setsockopt(socket, 6, 1, @ptrCast(&one), @sizeOf(c_int));
    var rcvbuf: c_int = 4 * 1024 * 1024;
    _ = c.setsockopt(socket, sol_socket, so_rcvbuf, @ptrCast(&rcvbuf), @sizeOf(c_int));
}

test "direct tunnel input queue is bounded and preserves ring order" {
    const t = std.testing;
    var threaded: std.Io.Threaded = .init(t.allocator, .{});
    defer threaded.deinit();
    var queue = InputQueue.init(threaded.io());

    var first: [tunnel_queue_bytes]u8 = undefined;
    for (&first, 0..) |*byte, i| byte.* = @intCast(i % 251);
    try t.expect(queue.put(&first));
    try t.expectEqual(tunnel_queue_bytes, queue.snapshot().len);

    var head: [tunnel_buffer_bytes]u8 = undefined;
    try t.expectEqual(tunnel_buffer_bytes, queue.peek(&head));
    try t.expectEqualSlices(u8, first[0..tunnel_buffer_bytes], &head);
    queue.consume(tunnel_buffer_bytes);

    var appended: [tunnel_buffer_bytes]u8 = undefined;
    @memset(&appended, 0xee);
    try t.expect(queue.put(&appended));

    var next: [tunnel_buffer_bytes]u8 = undefined;
    try t.expectEqual(tunnel_buffer_bytes, queue.peek(&next));
    try t.expectEqualSlices(u8, first[tunnel_buffer_bytes .. 2 * tunnel_buffer_bytes], &next);
    queue.consume(tunnel_queue_bytes - tunnel_buffer_bytes);
    try t.expectEqual(tunnel_buffer_bytes, queue.snapshot().len);
    try t.expectEqual(tunnel_buffer_bytes, queue.peek(&next));
    try t.expectEqualSlices(u8, &appended, &next);
}

test "host key negotiation is restricted to every pinned key type" {
    const t = std.testing;
    const Fake = struct {
        rsa: bool,
        ed25519: bool,

        fn recorded(context: *anyopaque, key_type: []const u8) ?[]const u8 {
            const self: *@This() = @ptrCast(@alignCast(context));
            if (self.rsa and std.mem.eql(u8, key_type, "ssh-rsa")) return "rsa-pin";
            if (self.ed25519 and std.mem.eql(u8, key_type, "ssh-ed25519")) return "ed-pin";
            return null;
        }
    };
    var fake: Fake = .{ .rsa = true, .ed25519 = true };
    const trust: TrustRoot = .{ .pins = .{ .context = &fake, .recorded = Fake.recorded } };
    var buf: [192:0]u8 = undefined;
    try t.expectEqualStrings(
        "ssh-ed25519,rsa-sha2-512,rsa-sha2-256,ssh-rsa",
        pinnedHostkeyMethods(trust, &buf).?,
    );

    const tofu: TrustRoot = .{ .pins = .{
        .context = &fake,
        .recorded = Fake.recorded,
        .trust_on_first_use = true,
    } };
    try t.expectEqual(@as(?[:0]const u8, null), pinnedHostkeyMethods(tofu, &buf));
}
