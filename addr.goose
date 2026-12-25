// webrtc.addr: IP addresses and ports, the protocols' own, so that webrtc
// needs no package but goose-crypto. This is the part of goose-net's
// net.ip that webrtc uses, with its layout (net::Addr and net::AddrPort
// have the same fields: a driver on goose-net converts by copying them,
// as webrtc.udp does): parsing IPv4 and IPv6 (with a zone), printing them
// the canonical way (RFC 5952), loopback, IPv4-mapped addresses, an
// address with a port ("[::1]:443").
//
//   let ap, ok = webrtc::addr_port_parse("[2001:db8::1]:3478");
//   print(ap, " ", webrtc::addr_is_loopback(ap.addr));   // [2001:db8::1]:3478 false
//
// An address keeps 16 bytes, IPv4 as ::ffff:a.b.c.d, and its kind: 4 for
// an IPv4 address, 6 for IPv6 (an IPv4-mapped one too, which prints as
// ::ffff:a.b.c.d and is not equal to the IPv4 address it maps; see
// addr_unmap), 0 for none. Go's rules: no leading zeros in IPv4 parts, at
// most four hex digits in an IPv6 group, "::" for at least one group.
//
// Names here start with addr_, Addr or AddrPort: the namespace is shared
// with the other layers.

namespace webrtc;

import std;

struct Addr {
    ip:   u8[16],    // IPv4 as ::ffff:a.b.c.d
    kind: i64,       // 4, 6, or 0 for no address
    zone: u8[..16],  // an IPv6 zone ("eth0", or a scope id's number), "" for none
}

struct AddrPort { addr: Addr, port: i64 }

fn addr_none() -> Addr { Addr { ip: [0; 16], kind: 0, zone: [] } }

fn addr_hex(c: u8) -> i64 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return c - 'a' + 10; }
    if c >= 'A' && c <= 'F' { return c - 'A' + 10; }
    return -1;
}

// --- Parsing ---------------------------------------------------------------

// An IPv4 address in dotted decimal, Go's netip way: four parts, no
// leading zeros, each at most 255.
fn addr_parse_ip4(s: const u8[:], out: u8[:]) -> bool {
    var part = 0;
    var digits = 0;
    var v: i64 = 0;
    for i in s.len {
        let c = s[i];
        if c >= '0' && c <= '9' {
            if digits == 1 && v == 0 { return false; }
            v = v * 10 + (c - '0');
            digits++;
            if v > 255 { return false; }
        } else if c == '.' {
            if digits == 0 || part == 3 { return false; }
            out[part] = v as! u8;
            part++;
            digits = 0;
            v = 0;
        } else {
            return false;
        }
    }
    if digits == 0 || part != 3 { return false; }
    out[3] = v as! u8;
    return true;
}

// An IP address: 4 for IPv4, 6 for IPv6 (an IPv4 tail allowed), 0 for
// neither; the 16 bytes (IPv4 as ::ffff:a.b.c.d). No zone.
fn addr_parse_ip(s: const u8[:]) -> u8[16], i64 {
    var ip: u8[16] = [0; 16];
    var v4: u8[4] = [0; 4];
    if addr_parse_ip4(s, v4) {
        ip[10] = 0xff; ip[11] = 0xff;
        for i in 4 { ip[12 + i] = v4[i]; }
        return ip, 4;
    }
    var ellipsis = -1;
    var p = 0;                      // the next byte of s
    if s.len >= 2 && s[0] == ':' && s[1] == ':' {
        ellipsis = 0;
        p = 2;
        if p == s.len { return ip, 6; }
    }
    var i = 0;                      // bytes of ip written
    while i < 16 {
        var off = 0;
        var acc: i64 = 0;
        while p + off < s.len {
            let v = addr_hex(s[p + off]);
            if v < 0 { break; }
            if off > 3 { return ip, 0; }
            acc = acc * 16 + v;
            off++;
        }
        if off == 0 { return ip, 0; }
        if p + off < s.len && s[p + off] == '.' {
            if (ellipsis < 0 && i != 12) || i + 4 > 16 { return ip, 0; }
            if !addr_parse_ip4(s[p..], v4) { return ip, 0; }
            for k in 4 { ip[i + k] = v4[k]; }
            i += 4;
            p = s.len;
            break;
        }
        ip[i] = (acc >> 8) as! u8;
        ip[i + 1] = (acc & 0xff) as! u8;
        i += 2;
        p += off;
        if p == s.len { break; }
        if s[p] != ':' || p + 1 == s.len { return ip, 0; }
        p++;
        if s[p] == ':' {
            if ellipsis >= 0 { return ip, 0; }
            ellipsis = i;
            p++;
            if p == s.len { break; }
        }
    }
    if p != s.len { return ip, 0; }
    if i < 16 {
        if ellipsis < 0 { return ip, 0; }
        let n = 16 - i;
        var k = i - 1;
        while k >= ellipsis { ip[k + n] = ip[k]; k--; }
        for z in ellipsis..ellipsis + n { ip[z] = 0; }
    } else if ellipsis >= 0 {
        return ip, 0;
    }
    return ip, 6;
}

fn addr_is_v4_bytes(ip: const u8[:]) -> bool {
    for i in 10 { if ip[i] != 0 { return false; } }
    return ip[10] == 0xff && ip[11] == 0xff;
}

// An address, IPv6 with a zone ("fe80::1%eth0") allowed (at most 15
// bytes of it); false for anything else.
fn addr_parse(s: const u8[:]) -> Addr, bool {
    var a = addr_none();
    let z = position(s, '%');
    let text = if z < 0 { s } else { s[..z] };
    let ip, kind = addr_parse_ip(text);
    if kind == 0 { return a, false; }
    if z >= 0 && (kind != 6 || z + 1 == s.len || s.len - z - 1 > 15) { return a, false; }
    a.ip = ip;
    a.kind = kind;
    if z >= 0 { a.zone.append(s[z + 1..]); }
    return a, true;
}

// The address of 4 bytes (IPv4) or 16 (IPv6), as on the wire.
fn addr_from_bytes(b: const u8[:]) -> Addr, bool {
    var a = addr_none();
    if b.len == 4 {
        a.ip[10] = 0xff; a.ip[11] = 0xff;
        for i in 4 { a.ip[12 + i] = b[i]; }
        a.kind = 4;
        return a, true;
    }
    if b.len == 16 {
        for i in 16 { a.ip[i] = b[i]; }
        a.kind = 6;
        return a, true;
    }
    return a, false;
}

// The address as on the wire: 4 bytes for IPv4, else 16; none for no address.
fn addr_bytes(a: const Addr&) -> u8[>..] {
    var out: u8[>..] = [];
    if a.kind == 4 { out.append(a.ip[12..16]); }
    else if a.kind == 6 { out.append(a.ip[..]); }
    return out;
}

// An IPv4-mapped IPv6 address as the IPv4 one; any other as it is.
fn addr_unmap(a: const Addr&) -> Addr {
    var r = copy(a);
    if r.kind == 6 && addr_is_v4_bytes(r.ip[..]) { r.kind = 4; r.zone.clear(); }
    return r;
}

fn addr_equal(a: const Addr&, b: const Addr&) -> bool {
    return a.kind == b.kind && a.ip[..] == b.ip[..] && a.zone[..] == b.zone[..];
}

// 127.0.0.0/8, ::1; an IPv4-mapped 127.x too, as Go's netip has it.
fn addr_is_loopback(a: const Addr&) -> bool {
    if a.kind == 0 { return false; }
    if addr_is_v4_bytes(a.ip[..]) { return a.ip[12] == 127; }
    if a.kind != 6 { return false; }
    for i in 15 { if a.ip[i] != 0 { return false; } }
    return a.ip[15] == 1;
}

// --- Printing --------------------------------------------------------------

fn addr_put_hex16(out: u8[>..]&, v: i64) {
    let digits = "0123456789abcdef";
    var started = false;
    var shift = 12;
    while shift >= 0 {
        let d = (v >> shift) & 15;
        if d != 0 || started || shift == 0 { out.push(digits[d]); started = true; }
        shift -= 4;
    }
}

fn addr_put_v4(out: u8[>..]&, b: const u8[:]) {
    for i in 4 {
        if i > 0 { out.push('.'); }
        format_int(out, b[i], 10, 0, ' ');
    }
}

// The address the canonical way: dotted IPv4; IPv6 as RFC 5952 has it
// (lower-case hex, no leading zeros, the longest run of two or more zero
// groups as "::", the first of equal runs), an IPv4-mapped one as
// ::ffff:a.b.c.d; "%zone" after. "invalid IP" for no address, as Go.
fn format(out: u8[>..]&, a: const Addr&) {
    if a.kind == 4 { addr_put_v4(out, a.ip[12..16]); return; }
    if a.kind != 6 { out.append("invalid IP"); return; }
    if addr_is_v4_bytes(a.ip[..]) {
        out.append("::ffff:");
        addr_put_v4(out, a.ip[12..16]);
    } else {
        var best = -1;
        var best_len = 1;
        var g = 0;
        while g < 8 {
            if a.ip[2 * g] == 0 && a.ip[2 * g + 1] == 0 {
                var e = g;
                while e < 8 && a.ip[2 * e] == 0 && a.ip[2 * e + 1] == 0 { e++; }
                if e - g > best_len { best = g; best_len = e - g; }
                g = e;
            } else {
                g++;
            }
        }
        g = 0;
        while g < 8 {
            if g == best {
                out.append("::");
                g += best_len;
                continue;
            }
            if g > 0 && g != best + best_len { out.push(':'); }
            addr_put_hex16(out, ((a.ip[2 * g] as i64) << 8) | a.ip[2 * g + 1]);
            g++;
        }
    }
    if a.zone.len > 0 {
        out.push('%');
        out.append(a.zone);
    }
}

fn addr_string(a: const Addr&) -> u8[>..] {
    var out: u8[>..] = [];
    format(out, a);
    return out;
}

// "1.2.3.4:80", "[::1]:80".
fn format(out: u8[>..]&, ap: const AddrPort&) {
    if ap.addr.kind == 6 { out.push('['); }
    format(out, ap.addr);
    if ap.addr.kind == 6 { out.push(']'); }
    out.push(':');
    format_int(out, ap.port, 10, 0, ' ');
}

fn addr_port_string(ap: const AddrPort&) -> u8[>..] {
    var out: u8[>..] = [];
    format(out, ap);
    return out;
}

// --- Ports -----------------------------------------------------------------

// A port in decimal, 0 to 65535; -1 for anything else.
fn addr_port_number(s: const u8[:]) -> i64 {
    if s.len == 0 || s.len > 5 { return -1; }
    var v: i64 = 0;
    for c in s {
        if c < '0' || c > '9' { return -1; }
        v = v * 10 + (c - '0');
    }
    return if v > 65535 { -1 } else { v };
}

// Go's SplitHostPort: "host:port", "[host]:port" (the brackets taken
// off; an IPv6 address needs them), ":port"; the host and the port as
// text, false for anything else (no port, brackets that do not close, a
// colon too many). The port is not checked further.
fn addr_split_host_port(s: const u8[:]) -> u8[>..], u8[>..], bool {
    var host: u8[>..] = [];
    var port: u8[>..] = [];
    var colon = -1;
    for i in s.len { if s[i] == ':' { colon = i; } }
    if colon < 0 { return host, port, false; }
    if s.len > 0 && s[0] == '[' {
        let close = position(s, ']');
        if close < 0 || close + 1 != colon { return host, port, false; }
        let h = s[1..close];
        if position(h, '[') >= 0 || position(h, ']') >= 0 { return host, port, false; }
        host.append(h);
    } else {
        let h = s[..colon];
        if position(h, ':') >= 0 || position(h, '[') >= 0 || position(h, ']') >= 0 { return host, port, false; }
        host.append(h);
    }
    let p = s[colon + 1..];
    if position(p, '[') >= 0 || position(p, ']') >= 0 { return host, port, false; }
    port.append(p);
    return host, port, true;
}

// An address and a port, as format writes them ("1.2.3.4:80",
// "[::1]:80", "[fe80::1%eth0]:80"); an IPv6 address must have brackets,
// an IPv4 one may not.
fn addr_port_parse(s: const u8[:]) -> AddrPort, bool {
    var ap = AddrPort { addr: addr_none(), port: 0 };
    let h, p, ok = addr_split_host_port(s);
    if !ok { return ap, false; }
    let a, aok = addr_parse(h);
    let port = addr_port_number(p);
    if !aok || port < 0 { return ap, false; }
    if (a.kind == 6) != (s.len > 0 && s[0] == '[') { return ap, false; }
    ap.addr = a;
    ap.port = port;
    return ap, true;
}
