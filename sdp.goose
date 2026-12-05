// webrtc.sdp: session descriptions (SDP, RFC 8866) and the pieces of
// JSEP's offer/answer (RFC 9429) that a peer connection needs, after
// pion/sdp and the SDP parts of pion/webrtc.
//
// An Sdp holds its lines in the order they came, each a type letter and
// the text after the "=", with the media section it belongs to (-1 for
// the session part). Lines are kept as written, unknown attributes among
// them, so parsing and writing back gives the same text; the typed
// accessors read the lines when asked. The text lives in the Sdp itself,
// up to SDP_MAX_TEXT bytes and SDP_MAX_LINES lines, so an Sdp is of fixed
// size: a peer connection can hold its local and remote ones as fields.
//
// sdp_parse refuses a line that is not "x=text", a type letter SDP does
// not define (RFC 8866 §5: such a description is to be ignored whole), a
// line out of §5's order or one that may come once given twice, a missing
// v=, o=, s= or t=, and o=, t=, c=, b=, m= and a= lines that do not follow
// their grammar. It takes "\r\n" or "\n" between lines; sdp_marshal writes
// "\r\n".
//
// The typed accessors cover what WebRTC uses: mid and BUNDLE (RFC 9143),
// ICE's attributes and candidates (RFC 8839), fingerprint (RFC 8122),
// setup (RFC 8842), direction, rtcp-mux (RFC 5761), rtcp-rsize (RFC
// 5506), rtpmap, fmtp and rtcp-fb (RFC 4566, 4585), extmap (RFC 8285),
// ssrc and ssrc-group (RFC 5576), msid (RFC 8830), sctp-port and
// max-message-size (RFC 8841). The builders keep §5's order whatever the
// order they are called in.
//
// sdp_create_offer and sdp_create_answer take the ICE credentials, the
// DTLS fingerprints and the candidates from the caller and give a
// description; the answer intersects the codecs (by name, clock rate,
// channels and the fmtp parameters that must agree), answers each
// direction and the DTLS role, keeps the BUNDLE group to the sections it
// accepts, and rejects with port 0 a section it has nothing for.
//
//   let offer, err, line = webrtc::sdp_parse(text);
//   let mid = webrtc::sdp_mid(offer, 0);
//   for c in webrtc::sdp_candidates(offer, 0) { ... }
//   let answer, e2 = webrtc::sdp_create_answer(offer, 1, 1, transport, sections, candidates);
//   var out: u8[>..] = [];
//   webrtc::sdp_marshal(out, answer);

namespace webrtc;

import std;
import webrtc;

let SDP_MAX_TEXT = 65536;
let SDP_MAX_LINES = 2048;

// sdp_parse's errors, and SDP_ERR_TOO_BIG for a builder that ran out of room.
let SDP_OK: i64 = 0;
let SDP_ERR_SYNTAX: i64 = 1;        // not "x=text", or a NUL or CR inside a line
let SDP_ERR_TYPE: i64 = 2;          // a type letter SDP does not define
let SDP_ERR_ORDER: i64 = 3;         // a line out of order, or twice where once is allowed
let SDP_ERR_MISSING: i64 = 4;       // no v=, o=, s= or t=
let SDP_ERR_VERSION: i64 = 5;       // v= other than 0
let SDP_ERR_ORIGIN: i64 = 6;
let SDP_ERR_TIMING: i64 = 7;
let SDP_ERR_CONNECTION: i64 = 8;
let SDP_ERR_BANDWIDTH: i64 = 9;
let SDP_ERR_MEDIA: i64 = 10;
let SDP_ERR_ATTRIBUTE: i64 = 11;    // an attribute name that is not a token
let SDP_ERR_TOO_BIG: i64 = 12;      // past SDP_MAX_TEXT or SDP_MAX_LINES

fn sdp_error_text(e: i64) -> const u8[:] {
    if e == SDP_ERR_SYNTAX { return "sdp: malformed line"; }
    if e == SDP_ERR_TYPE { return "sdp: unknown line type"; }
    if e == SDP_ERR_ORDER { return "sdp: line out of order"; }
    if e == SDP_ERR_MISSING { return "sdp: missing v=, o=, s= or t="; }
    if e == SDP_ERR_VERSION { return "sdp: version is not 0"; }
    if e == SDP_ERR_ORIGIN { return "sdp: malformed o= line"; }
    if e == SDP_ERR_TIMING { return "sdp: malformed t= line"; }
    if e == SDP_ERR_CONNECTION { return "sdp: malformed c= line"; }
    if e == SDP_ERR_BANDWIDTH { return "sdp: malformed b= line"; }
    if e == SDP_ERR_MEDIA { return "sdp: malformed m= line"; }
    if e == SDP_ERR_ATTRIBUTE { return "sdp: malformed a= line"; }
    if e == SDP_ERR_TOO_BIG { return "sdp: description too large"; }
    return "";
}

// Directions (RFC 8866 §6.7); a section says none when it is sendrecv.
let SDP_SENDRECV: i64 = 1;
let SDP_SENDONLY: i64 = 2;
let SDP_RECVONLY: i64 = 3;
let SDP_INACTIVE: i64 = 4;

// DTLS roles, a=setup (RFC 8842, after RFC 4145); SDP_SETUP_NONE: no a=setup.
let SDP_SETUP_NONE: i64 = 0;
let SDP_SETUP_ACTPASS: i64 = 1;
let SDP_SETUP_ACTIVE: i64 = 2;
let SDP_SETUP_PASSIVE: i64 = 3;
let SDP_SETUP_HOLDCONN: i64 = 4;

// One line: its type letter and where the text after "=" is in the
// Sdp's text; media is the section's index, -1 for the session part.
struct SdpLine { media: i16, typ: u8, at: u32, n: u32 }

struct Sdp {
    lines: SdpLine[..SDP_MAX_LINES] = [],
    media_count: i64 = 0,
    overflow: bool = false,         // a builder ran out of room; sdp_create_* report it as SDP_ERR_TOO_BIG
    text: u8[..SDP_MAX_TEXT] = [],
}

// --- Characters and numbers -------------------------------------------------------------

// RFC 8866's token: what attribute names, bandwidth types and the like are made of.
fn sdp_is_token_char(c: u8) -> bool {
    if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') { return true; }
    return c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' || c == '*' || c == '+' ||
           c == '-' || c == '.' || c == '^' || c == '_' || c == '`' || c == '{' || c == '|' || c == '}' || c == '~';
}

fn sdp_is_token(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    for c in s { if !sdp_is_token_char(c) { return false; } }
    return true;
}

fn sdp_lower(c: u8) -> u8 { if c >= 'A' && c <= 'Z' { c + 32 } else { c } }

// ASCII comparison without case: codec names, hash names, transports.
fn sdp_equal_fold(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len { if sdp_lower(a[i]) != sdp_lower(b[i]) { return false; } }
    return true;
}

// A decimal number: one to twenty digits, no sign, within u64.
fn sdp_digits(s: const u8[:]) -> u64, bool {
    if s.len == 0 || s.len > 20 { return 0, false; }
    for c in s { if c < '0' || c > '9' { return 0, false; } }
    return parse_uint(s);
}

// A decimal number no larger than max.
fn sdp_number(s: const u8[:], max: u64) -> i64, bool {
    let v, ok = sdp_digits(s);
    if !ok || v > max { return 0, false; }
    return v as! i64, true;
}

// --- Lines --------------------------------------------------------------------------------

fn sdp_new_empty() -> Sdp { Sdp { .. } }

fn sdp_line_count(d: const Sdp&) -> i64 { d.lines.len }

// The text of line i, after its "x=".
fn sdp_line_text(d: const Sdp&, i: i64) -> const u8[:] {
    let a: i64 = d.lines[i].at;
    let b = a + d.lines[i].n;
    return d.text[a..b];
}

fn sdp_line_type(d: const Sdp&, i: i64) -> u8 { d.lines[i].typ }
fn sdp_line_media(d: const Sdp&, i: i64) -> i64 { d.lines[i].media }

// Where a type of line goes in its part (RFC 8866 §5's order); -1 for
// one that part does not have. t= and its r= lines share a place.
fn sdp_rank(media: bool, typ: u8) -> i64 {
    if media {
        return match typ { 'm' => 0, 'i' => 1, 'c' => 2, 'b' => 3, 'k' => 4, 'a' => 5, _ => -1 };
    }
    return match typ { 'v' => 0, 'o' => 1, 's' => 2, 'i' => 3, 'u' => 4, 'e' => 5, 'p' => 6, 'c' => 7, 'b' => 8,
                       't' => 9, 'r' => 9, 'z' => 10, 'k' => 11, 'a' => 12, _ => -1 };
}

// Whether a part has at most one line of the type.
fn sdp_once(media: bool, typ: u8) -> bool {
    if media { return typ == 'm' || typ == 'i' || typ == 'k'; }
    return typ == 'v' || typ == 'o' || typ == 's' || typ == 'i' || typ == 'u' || typ == 'c' || typ == 'z' || typ == 'k';
}

// Stores text as a new line's; -1 when there is no room.
fn sdp_store(d: Sdp&, media: i64, typ: u8, text: const u8[:]) -> i64 {
    if d.lines.len == d.lines.cap || d.text.len + text.len > d.text.cap { d.overflow = true; return -1; }
    let at = d.text.len;
    d.text.append(text);
    d.lines.push(SdpLine { media: media as! i16, typ: typ, at: at as! u32, n: text.len as! u32 });
    return d.lines.len - 1;
}

// Section media's lines are [first, end): the session part's for -1.
fn sdp_section(d: const Sdp&, media: i64) -> i64, i64 {
    var first = d.lines.len;
    var end = d.lines.len;
    var found = false;
    for l, i in d.lines {
        let m: i64 = l.media;
        if m == media && !found { first = i; found = true; }
        if m > media { end = i; break; }
    }
    if !found { first = end; }
    return first, end;
}

// Adds a line of type typ to a section (-1: the session part), after the
// lines of its type and those before it in §5's order.
fn sdp_add_line(d: Sdp&, media: i64, typ: u8, text: const u8[:]) {
    let rank = sdp_rank(media >= 0, typ);
    assert(rank >= 0 && typ != 'm' && media < d.media_count);
    let first, end = sdp_section(d, media);
    if d.lines.len == d.lines.cap || d.text.len + text.len > d.text.cap { d.overflow = true; return; }
    var at = end;
    while at > first && sdp_rank(media >= 0, d.lines[at - 1].typ) > rank { at--; }
    let off = d.text.len;
    d.text.append(text);
    insert_at(d.lines, at, SdpLine { media: media as! i16, typ: typ, at: off as! u32, n: text.len as! u32 });
}

// Points line i at new text.
fn sdp_replace_line(d: Sdp&, i: i64, text: const u8[:]) {
    if d.text.len + text.len > d.text.cap { d.overflow = true; return; }
    let off = d.text.len;
    d.text.append(text);
    d.lines[i].at = off as! u32;
    d.lines[i].n = text.len as! u32;
}

// F(i) for each line of a section of the type.
fn each_sdp_line<F>(d: const Sdp&, media: i64, typ: u8) {
    for l, i in d.lines { if l.media == media && l.typ == typ { F(i); } }
}

// The text of a section's first line of the type, "" and false if none.
fn sdp_line_of(d: const Sdp&, media: i64, typ: u8) -> const u8[:], bool {
    for l, i in d.lines { if l.media == media && l.typ == typ { return sdp_line_text(d, i), true; } }
    return "", false;
}

// --- Parsing ------------------------------------------------------------------------------

// o=<username> <sess-id> <sess-version> <nettype> <addrtype> <unicast-address>
fn sdp_check_origin(v: const u8[:]) -> bool {
    let f = split(v, ' ');
    if f.len != 6 { return false; }
    for x in f { if x.len == 0 { return false; } }
    let a, ok1 = sdp_digits(f[1]);
    let b, ok2 = sdp_digits(f[2]);
    return ok1 && ok2 && sdp_is_token(f[3]) && sdp_is_token(f[4]);
}

// t=<start-time> <stop-time>
fn sdp_check_timing(v: const u8[:]) -> bool {
    let f = split(v, ' ');
    if f.len != 2 { return false; }
    let a, ok1 = sdp_digits(f[0]);
    let b, ok2 = sdp_digits(f[1]);
    return ok1 && ok2;
}

// c=<nettype> <addrtype> <connection-address>
fn sdp_check_connection(v: const u8[:]) -> bool {
    let f = split(v, ' ');
    return f.len == 3 && sdp_is_token(f[0]) && sdp_is_token(f[1]) && f[2].len > 0;
}

// b=<bwtype>:<bandwidth>
fn sdp_check_bandwidth(v: const u8[:]) -> bool {
    let t, n, found = split_once(v, ':');
    let x, ok = sdp_digits(n);
    return found && sdp_is_token(t) && ok;
}

// m=<media> <port>[/<number of ports>] <proto> <fmt> ...
fn sdp_check_media(v: const u8[:]) -> bool {
    let f = split(v, ' ');
    if f.len < 4 || !sdp_is_token(f[0]) { return false; }
    let p, count, has_count = split_once(f[1], '/');
    let port, ok = sdp_number(p, 65535);
    if !ok { return false; }
    if has_count {
        let c, cok = sdp_number(count, 65535);
        if !cok { return false; }
    }
    if f[2].len == 0 { return false; }
    for c in f[2] { if !sdp_is_token_char(c) && c != '/' { return false; } }
    for i in 3..f.len { if !sdp_is_token(f[i]) { return false; } }
    return true;
}

// a=<attribute-name>[:<attribute-value>]
fn sdp_check_attribute(v: const u8[:]) -> bool {
    let name, value, found = split_once(v, ':');
    return sdp_is_token(name);
}

// What a line of the type must look like; SDP_OK when it does.
fn sdp_check_line(typ: u8, v: const u8[:]) -> i64 {
    if typ == 'v' { return if v == "0" { SDP_OK } else { SDP_ERR_VERSION }; }
    if typ == 'o' { return if sdp_check_origin(v) { SDP_OK } else { SDP_ERR_ORIGIN }; }
    if typ == 't' { return if sdp_check_timing(v) { SDP_OK } else { SDP_ERR_TIMING }; }
    if typ == 'c' { return if sdp_check_connection(v) { SDP_OK } else { SDP_ERR_CONNECTION }; }
    if typ == 'b' { return if sdp_check_bandwidth(v) { SDP_OK } else { SDP_ERR_BANDWIDTH }; }
    if typ == 'm' { return if sdp_check_media(v) { SDP_OK } else { SDP_ERR_MEDIA }; }
    if typ == 'a' { return if sdp_check_attribute(v) { SDP_OK } else { SDP_ERR_ATTRIBUTE }; }
    return SDP_OK;
}

// A session description from its text. The description, SDP_OK or the
// error, and the line (from 1) the error is on.
fn sdp_parse(s: const u8[:]) -> Sdp, i64, i64 {
    var d = Sdp { .. };
    var pos = 0;
    var line_no = 0;
    var media: i64 = -1;
    var last = -1;                  // the rank of the part's last line
    var seen_t = false;
    while pos < s.len {
        line_no++;
        var end = pos;
        while end < s.len && s[end] != '\n' { end++; }
        var l = s[pos..end];
        pos = end + 1;
        if l.len > 0 && l[l.len - 1] == '\r' { l = l[..l.len - 1]; }
        if l.len == 0 {
            // Only blank lines may follow the last line.
            var rest = true;
            for c in s[min(pos, s.len)..] { if c != '\r' && c != '\n' { rest = false; } }
            if rest { break; }
            return d, SDP_ERR_SYNTAX, line_no;
        }
        if l.len < 2 || l[1] != '=' || l[0] < 'a' || l[0] > 'z' { return d, SDP_ERR_SYNTAX, line_no; }
        let typ = l[0];
        let v = l[2..];
        for c in v { if c == 0 || c == '\r' { return d, SDP_ERR_SYNTAX, line_no; } }
        if sdp_rank(false, typ) < 0 && typ != 'm' { return d, SDP_ERR_TYPE, line_no; }
        // The order: v, o, s first; t before the first m; then each
        // section's lines after its m.
        if typ == 'm' {
            if !seen_t { return d, SDP_ERR_MISSING, line_no; }
            media++;
            last = 0;
            d.media_count = media + 1;
        } else {
            let rank = sdp_rank(media >= 0, typ);
            if rank < 0 { return d, SDP_ERR_ORDER, line_no; }
            if last < 0 && typ != 'v' { return d, SDP_ERR_MISSING, line_no; }
            if media < 0 && last <= 1 && rank != last + 1 { return d, if rank > last + 1 { SDP_ERR_MISSING } else { SDP_ERR_ORDER }, line_no; }
            if rank < last || (rank == last && sdp_once(media >= 0, typ)) { return d, SDP_ERR_ORDER, line_no; }
            if typ == 'r' && last != 9 { return d, SDP_ERR_ORDER, line_no; }
            if media < 0 && rank > 9 && !seen_t { return d, SDP_ERR_MISSING, line_no; }
            if typ == 't' { seen_t = true; }
            last = rank;
        }
        let e = sdp_check_line(typ, v);
        if e != SDP_OK { return d, e, line_no; }
        if sdp_store(d, media, typ, v) < 0 { return d, SDP_ERR_TOO_BIG, line_no; }
    }
    if last < 0 || (media < 0 && last < 2) || !seen_t { return d, SDP_ERR_MISSING, line_no; }
    return d, SDP_OK, 0;
}

// --- Writing ------------------------------------------------------------------------------

// Appends the description's text, each line ended by "\r\n".
fn sdp_marshal(out: u8[>..]&, d: const Sdp&) {
    for l, i in d.lines {
        out.push(l.typ);
        out.push('=');
        out.append(sdp_line_text(d, i));
        out.append("\r\n");
    }
}

fn sdp_string(d: const Sdp&) -> u8[>..] {
    var out: u8[>..] = [];
    sdp_marshal(out, d);
    return out;
}

// --- Session lines ------------------------------------------------------------------------

// A new description: v=0, o=- <session_id> <version> IN IP4 0.0.0.0,
// s=- and t=0 0, as JSEP writes them (RFC 9429 §5.2.1).
fn sdp_new(session_id: u64, version: u64) -> Sdp {
    var d = Sdp { .. };
    sdp_store(d, -1, 'v', "0");
    sdp_store(d, -1, 'o', str("- ", session_id, " ", version, " IN IP4 0.0.0.0"));
    sdp_store(d, -1, 's', "-");
    sdp_store(d, -1, 't', "0 0");
    return d;
}

// The o= line's fields.
struct SdpOrigin {
    username: u8[..256] = "",
    session_id: u64 = 0,
    session_version: u64 = 0,
    nettype: u8[..16] = "",
    addrtype: u8[..16] = "",
    address: u8[..256] = "",
}

fn sdp_origin(d: const Sdp&) -> SdpOrigin {
    var o = SdpOrigin { .. };
    let v, ok = sdp_line_of(d, -1, 'o');
    let f = split(v, ' ');
    if f.len != 6 { return o; }
    if f[0].len <= o.username.cap { o.username.append(f[0]); }
    o.session_id = sdp_digits(f[1]);
    o.session_version = sdp_digits(f[2]);
    if f[3].len <= o.nettype.cap { o.nettype.append(f[3]); }
    if f[4].len <= o.addrtype.cap { o.addrtype.append(f[4]); }
    if f[5].len <= o.address.cap { o.address.append(f[5]); }
    return o;
}

fn sdp_session_name(d: const Sdp&) -> const u8[:] {
    let v, ok = sdp_line_of(d, -1, 's');
    return v;
}

// The c= line's address for a section, the session's when it has none.
fn sdp_connection_address(d: const Sdp&, media: i64) -> const u8[:], bool {
    var v, ok = sdp_line_of(d, media, 'c');
    if !ok && media >= 0 { v, ok = sdp_line_of(d, -1, 'c'); }
    if !ok { return "", false; }
    let f = split(v, ' ');
    if f.len != 3 { return "", false; }
    return f[2], true;
}

// --- Media sections -----------------------------------------------------------------------

fn sdp_media_count(d: const Sdp&) -> i64 { d.media_count }

// The m= line of section k.
fn sdp_media_line(d: const Sdp&, k: i64) -> const u8[:] {
    let v, ok = sdp_line_of(d, k, 'm');
    return v;
}

fn sdp_media_kind(d: const Sdp&, k: i64) -> const u8[:] {
    let kind, rest, ok = split_once(sdp_media_line(d, k), ' ');
    return kind;
}

fn sdp_media_port(d: const Sdp&, k: i64) -> i64 {
    let f = split(sdp_media_line(d, k), ' ');
    if f.len < 2 { return 0; }
    let p, count, has_count = split_once(f[1], '/');
    let port, ok = sdp_number(p, 65535);
    return port;
}

fn sdp_media_proto(d: const Sdp&, k: i64) -> const u8[:] {
    let f = split(sdp_media_line(d, k), ' ');
    if f.len < 3 { return ""; }
    return f[2];
}

// The formats after the proto, as written ("111 0 8", "webrtc-datachannel").
fn sdp_media_formats(d: const Sdp&, k: i64) -> const u8[:] {
    let m = sdp_media_line(d, k);
    var spaces = 0;
    for c, i in m {
        if c == ' ' { spaces++; if spaces == 3 { return m[i + 1..]; } }
    }
    return "";
}

// Starts a new media section, with JSEP's "c=IN IP4 0.0.0.0"; its index.
// formats may be "", for sdp_add_codec to fill in.
fn sdp_add_media(d: Sdp&, kind: const u8[:], port: i64, proto: const u8[:], formats: const u8[:]) -> i64 {
    let k = d.media_count;
    var m: u8[>..] = [];
    format(m, kind, " ", port, " ", proto);
    if formats.len > 0 { format(m, " ", formats); }
    if sdp_store(d, k, 'm', m) < 0 { return -1; }
    d.media_count = k + 1;
    sdp_add_line(d, k, 'c', "IN IP4 0.0.0.0");
    return k;
}

// Rewrites section k's port (0 rejects it).
fn sdp_set_media_port(d: Sdp&, k: i64, port: i64) {
    let first, end = sdp_section(d, k);
    if first == end { return; }
    let m = sdp_line_text(d, first);
    let f = split(m, ' ');
    if f.len < 3 { return; }
    let p, count, has_count = split_once(f[1], '/');
    var t: u8[>..] = [];
    format(t, f[0], " ", port);
    if has_count { format(t, "/", count); }
    t.append(m[f[0].len + 1 + f[1].len..]);
    sdp_replace_line(d, first, t);
}

// Appends a format to section k's m= line.
fn sdp_add_format(d: Sdp&, k: i64, format_: const u8[:]) {
    let first, end = sdp_section(d, k);
    if first == end { return; }
    let m = sdp_line_text(d, first);
    var t: u8[>..] = [];
    t.append(m);
    if m.len > 0 && m[m.len - 1] != ' ' { t.push(' '); }
    t.append(format_);
    sdp_replace_line(d, first, t);
}

// --- Attributes ---------------------------------------------------------------------------

// The name of an a= line's attribute, and its value (after the first
// ':', as written).
fn sdp_attribute_parts(v: const u8[:]) -> const u8[:], const u8[:], bool {
    return split_once(v, ':');
}

// The value of a section's first attribute of that name (-1: the
// session's), and whether there is one; a flag attribute's value is "".
fn sdp_attribute(d: const Sdp&, media: i64, name: const u8[:]) -> const u8[:], bool {
    for l, i in d.lines {
        if l.media == media && l.typ == 'a' {
            let n, v, has = sdp_attribute_parts(sdp_line_text(d, i));
            if n == name { return v, true; }
        }
    }
    return "", false;
}

fn sdp_has_attribute(d: const Sdp&, media: i64, name: const u8[:]) -> bool {
    let v, ok = sdp_attribute(d, media, name);
    return ok;
}

// A section's attribute, else the session's (for those either may carry:
// ice-ufrag, ice-pwd, ice-options, fingerprint, setup, direction).
fn sdp_attribute_or_session(d: const Sdp&, media: i64, name: const u8[:]) -> const u8[:], bool {
    var v, ok = sdp_attribute(d, media, name);
    if !ok && media >= 0 { v, ok = sdp_attribute(d, -1, name); }
    return v, ok;
}

// F(value) for each of a section's attributes of that name, in order.
fn each_sdp_attribute<F>(d: const Sdp&, media: i64, name: const u8[:]) {
    for l, i in d.lines {
        if l.media == media && l.typ == 'a' {
            let n, v, has = sdp_attribute_parts(sdp_line_text(d, i));
            if n == name { F(v); }
        }
    }
}

// Adds a=name:value (pion's WithValueAttribute).
fn sdp_add_attribute(d: Sdp&, media: i64, name: const u8[:], value: const u8[:]) {
    var t: u8[>..] = [];
    format(t, name, ":", value);
    sdp_add_line(d, media, 'a', t);
}

// Adds a=name (pion's WithPropertyAttribute).
fn sdp_add_flag(d: Sdp&, media: i64, name: const u8[:]) { sdp_add_line(d, media, 'a', name); }

// Removes a section's attributes of that name.
fn sdp_remove_attribute(d: Sdp&, media: i64, name: const u8[:]) {
    var i = 0;
    while i < d.lines.len {
        let l = d.lines[i];
        if l.media == media && l.typ == 'a' {
            let n, v, has = sdp_attribute_parts(sdp_line_text(d, i));
            if n == name { remove_at(d.lines, i); continue; }
        }
        i++;
    }
}

// Sets a=name:value: the first of that name rewritten, the others removed.
fn sdp_set_attribute(d: Sdp&, media: i64, name: const u8[:], value: const u8[:]) {
    sdp_remove_attribute(d, media, name);
    sdp_add_attribute(d, media, name, value);
}

// --- mid and BUNDLE (RFC 9143) ------------------------------------------------------------

fn sdp_mid(d: const Sdp&, k: i64) -> const u8[:] {
    let v, ok = sdp_attribute(d, k, "mid");
    return v;
}

// The section whose a=mid is mid, -1 if none.
fn sdp_media_by_mid(d: const Sdp&, mid: const u8[:]) -> i64 {
    for k in d.media_count { if sdp_has_attribute(d, k, "mid") && sdp_mid(d, k) == mid { return k; } }
    return -1;
}

// The mids of the first a=group with these semantics ("BUNDLE", "LS"),
// and whether there is one.
fn sdp_group(d: const Sdp&, semantics: const u8[:]) -> const u8[:][>..], bool {
    for l, i in d.lines {
        if l.media == -1 && l.typ == 'a' {
            let n, v, has = sdp_attribute_parts(sdp_line_text(d, i));
            if n == "group" {
                let f = words(v);
                if f.len > 0 && f[0] == semantics {
                    var mids: const u8[:][>..] = [];
                    for j in 1..f.len { mids.push(f[j]); }
                    return mids, true;
                }
            }
        }
    }
    return [], false;
}

fn sdp_bundle_group(d: const Sdp&) -> const u8[:][>..], bool { return sdp_group(d, "BUNDLE"); }

// --- ICE (RFC 8839) -----------------------------------------------------------------------

fn sdp_ice_ufrag(d: const Sdp&, k: i64) -> const u8[:] {
    let v, ok = sdp_attribute_or_session(d, k, "ice-ufrag");
    return v;
}

fn sdp_ice_pwd(d: const Sdp&, k: i64) -> const u8[:] {
    let v, ok = sdp_attribute_or_session(d, k, "ice-pwd");
    return v;
}

// Whether a=ice-options (the section's or the session's) lists the option.
fn sdp_ice_option(d: const Sdp&, k: i64, option: const u8[:]) -> bool {
    var found = false;
    each_sdp_attribute(d, k, "ice-options") { for w in words(it) { if w == option { found = true; } } };
    if k >= 0 { each_sdp_attribute(d, -1, "ice-options") { for w in words(it) { if w == option { found = true; } } }; }
    return found;
}

fn sdp_ice_trickle(d: const Sdp&, k: i64) -> bool { sdp_ice_option(d, k, "trickle") }

fn sdp_ice_lite(d: const Sdp&) -> bool { sdp_has_attribute(d, -1, "ice-lite") }

// a=end-of-candidates, in the section or the session (RFC 8840 §8.2).
fn sdp_end_of_candidates(d: const Sdp&, k: i64) -> bool {
    return sdp_has_attribute(d, k, "end-of-candidates") || sdp_has_attribute(d, -1, "end-of-candidates");
}

// A candidate attribute's fields (RFC 8839 §5.1):
//   foundation component transport priority address port typ type
//   [raddr address] [rport port] *(name value)
struct SdpCandidate {
    foundation: u8[..32] = "",
    component: i64 = 1,
    transport: u8[..16] = "udp",    // as written; "udp" or "tcp" (compared without case)
    priority: u32 = 0,
    address: u8[..256] = "",        // an IP address or an mDNS name
    port: i64 = 0,
    typ: u8[..8] = "host",          // host, srflx, prflx or relay
    related_address: u8[..256] = "",    // raddr; "" when not given
    related_port: i64 = -1,         // rport; -1 when not given
    tcptype: u8[..16] = "",         // active, passive or so (RFC 6544)
    generation: i64 = -1,           // -1 when not given
    ufrag: u8[..256] = "",          // "" when not given
    extensions: u8[..512] = "",     // the other name/value pairs, as written
}

fn sdp_put_bounded<B>(dst: B&, s: const u8[:]) -> bool {
    if s.len > dst.cap { return false; }
    dst.clear();
    dst.append(s);
    return true;
}

// A candidate from an a=candidate value, with or without its
// "candidate:" (or "a=candidate:") in front, as an ICE agent's trickled
// candidate has it.
fn sdp_parse_candidate(s: const u8[:]) -> SdpCandidate, bool {
    var c = SdpCandidate { .. };
    var v = s;
    if starts_with(v, "a=") { v = v[2..]; }
    if starts_with(v, "candidate:") { v = v[10..]; }
    let f = split(v, ' ');
    if f.len < 8 || f[6] != "typ" { return c, false; }
    for x in f { if x.len == 0 { return c, false; } }
    // foundation = 1*32 ice-char (ALPHA / DIGIT / "+" / "/")
    if f[0].len > 32 { return c, false; }
    for ch in f[0] { if !ascii::is_alnum(ch) && ch != '+' && ch != '/' { return c, false; } }
    c.foundation.append(f[0]);
    let comp, ok1 = sdp_number(f[1], 256);
    let prio, ok2 = sdp_number(f[3], 4294967295);
    let port, ok3 = sdp_number(f[5], 65535);
    if !ok1 || comp < 1 || !ok2 || !ok3 || !sdp_is_token(f[2]) { return c, false; }
    c.component = comp;
    c.priority = prio as! u32;
    c.port = port;
    if !sdp_put_bounded(c.transport, f[2]) || !sdp_put_bounded(c.address, f[4]) || !sdp_is_token(f[7]) ||
       !sdp_put_bounded(c.typ, f[7]) { return c, false; }
    var i = 8;
    if i + 1 < f.len && f[i] == "raddr" {
        if !sdp_put_bounded(c.related_address, f[i + 1]) { return c, false; }
        i += 2;
    }
    if i + 1 < f.len && f[i] == "rport" {
        let rp, ok = sdp_number(f[i + 1], 65535);
        if !ok { return c, false; }
        c.related_port = rp;
        i += 2;
    }
    // Then name/value pairs.
    if (f.len - i) % 2 != 0 { return c, false; }
    while i < f.len {
        let name = f[i];
        let value = f[i + 1];
        if !sdp_is_token(name) { return c, false; }
        if name == "generation" {
            let g, ok = sdp_number(value, 4294967295);
            if !ok { return c, false; }
            c.generation = g;
        } else if name == "tcptype" {
            if !sdp_put_bounded(c.tcptype, value) { return c, false; }
        } else if name == "ufrag" {
            if !sdp_put_bounded(c.ufrag, value) { return c, false; }
        } else {
            let need = c.extensions.len + (if c.extensions.len > 0 { 1 } else { 0 }) + name.len + 1 + value.len;
            if need > c.extensions.cap { return c, false; }
            if c.extensions.len > 0 { c.extensions.push(' '); }
            format(c.extensions, name, " ", value);
        }
        i += 2;
    }
    return c, true;
}

// Appends a candidate attribute's value (without "candidate:"), in RFC
// 8839's order: raddr, rport, then tcptype, generation, ufrag and the rest.
fn sdp_format_candidate(out: u8[>..]&, c: const SdpCandidate&) {
    format(out, c.foundation, " ", c.component, " ", c.transport, " ", c.priority, " ", c.address, " ", c.port,
           " typ ", c.typ);
    if c.related_address.len > 0 { format(out, " raddr ", c.related_address); }
    if c.related_port >= 0 { format(out, " rport ", c.related_port); }
    if c.tcptype.len > 0 { format(out, " tcptype ", c.tcptype); }
    if c.generation >= 0 { format(out, " generation ", c.generation); }
    if c.ufrag.len > 0 { format(out, " ufrag ", c.ufrag); }
    if c.extensions.len > 0 { format(out, " ", c.extensions); }
}

fn sdp_candidate_string(c: const SdpCandidate&) -> u8[>..] {
    var out: u8[>..] = [];
    out.append("candidate:");
    sdp_format_candidate(out, c);
    return out;
}

// A section's candidates; false if one of them is malformed (those
// before it are kept).
fn sdp_candidates(d: const Sdp&, k: i64) -> SdpCandidate[>..], bool {
    var cs: SdpCandidate[>..] = [];
    var ok = true;
    each_sdp_attribute(d, k, "candidate") {
        let c, good = sdp_parse_candidate(it);
        if good && ok { cs.push(c); } else { ok = false; }
    };
    return cs, ok;
}

fn sdp_add_candidate(d: Sdp&, k: i64, c: const SdpCandidate&) {
    var v: u8[>..] = [];
    sdp_format_candidate(v, c);
    sdp_add_attribute(d, k, "candidate", v);
}

// --- DTLS: fingerprint (RFC 8122) and setup (RFC 8842) -----------------------------------

struct SdpFingerprint {
    algorithm: u8[..16] = "",       // the hash's name, in lower case: "sha-256"
    digest: u8[..64] = [],          // its bytes
}

// "sha-256 AB:CD:..." into its algorithm and bytes.
fn sdp_parse_fingerprint(v: const u8[:]) -> SdpFingerprint, bool {
    var f = SdpFingerprint { .. };
    let alg, hex, found = split_once(v, ' ');
    if !found || !sdp_is_token(alg) || alg.len > f.algorithm.cap || hex.len == 0 { return f, false; }
    for c in alg { f.algorithm.push(sdp_lower(c)); }
    // Two hex digits per byte, ':' between them.
    if (hex.len + 1) % 3 != 0 || (hex.len + 1) / 3 > f.digest.cap { return f, false; }
    var i = 0;
    while i < hex.len {
        let a = ascii::hex_value(hex[i]);
        let b = ascii::hex_value(hex[i + 1]);
        if a < 0 || b < 0 { return f, false; }
        if i + 2 < hex.len && hex[i + 2] != ':' { return f, false; }
        f.digest.push((a * 16 + b) as! u8);
        i += 3;
    }
    return f, true;
}

// "sha-256 AB:CD:...", upper-case hex as RFC 8122 §5 writes it.
fn sdp_format_fingerprint(out: u8[>..]&, f: const SdpFingerprint&) {
    let digits = "0123456789ABCDEF";
    out.append(f.algorithm);
    out.push(' ');
    for b, i in f.digest {
        if i > 0 { out.push(':'); }
        out.push(digits[(b >> 4) as i64]);
        out.push(digits[(b & 15) as i64]);
    }
}

// A section's fingerprints, the session's when it has none.
fn sdp_fingerprints(d: const Sdp&, k: i64) -> SdpFingerprint[>..], bool {
    var fs: SdpFingerprint[>..] = [];
    var ok = true;
    each_sdp_attribute(d, k, "fingerprint") {
        let f, good = sdp_parse_fingerprint(it);
        if good { fs.push(f); } else { ok = false; }
    };
    if fs.len == 0 && k >= 0 && ok {
        each_sdp_attribute(d, -1, "fingerprint") {
            let f, good = sdp_parse_fingerprint(it);
            if good { fs.push(f); } else { ok = false; }
        };
    }
    return fs, ok;
}

fn sdp_add_fingerprint(d: Sdp&, k: i64, f: const SdpFingerprint&) {
    var v: u8[>..] = [];
    sdp_format_fingerprint(v, f);
    sdp_add_attribute(d, k, "fingerprint", v);
}

fn sdp_setup_text(role: i64) -> const u8[:] {
    if role == SDP_SETUP_ACTPASS { return "actpass"; }
    if role == SDP_SETUP_ACTIVE { return "active"; }
    if role == SDP_SETUP_PASSIVE { return "passive"; }
    if role == SDP_SETUP_HOLDCONN { return "holdconn"; }
    return "";
}

fn sdp_parse_setup(v: const u8[:]) -> i64 {
    if v == "actpass" { return SDP_SETUP_ACTPASS; }
    if v == "active" { return SDP_SETUP_ACTIVE; }
    if v == "passive" { return SDP_SETUP_PASSIVE; }
    if v == "holdconn" { return SDP_SETUP_HOLDCONN; }
    return SDP_SETUP_NONE;
}

// A section's a=setup (the session's when it has none), SDP_SETUP_NONE if neither.
fn sdp_setup(d: const Sdp&, k: i64) -> i64 {
    let v, ok = sdp_attribute_or_session(d, k, "setup");
    return if ok { sdp_parse_setup(v) } else { SDP_SETUP_NONE };
}

// The role an answer takes to an offer's (RFC 8842 §5.1): actpass gets
// prefer (active unless passive is asked for), active gets passive,
// passive gets active. An offer without a=setup is active (§5.2).
fn sdp_answer_setup(offered: i64, prefer: i64) -> i64 {
    if offered == SDP_SETUP_ACTPASS { return if prefer == SDP_SETUP_PASSIVE { SDP_SETUP_PASSIVE } else { SDP_SETUP_ACTIVE }; }
    if offered == SDP_SETUP_PASSIVE { return SDP_SETUP_ACTIVE; }
    if offered == SDP_SETUP_HOLDCONN { return SDP_SETUP_HOLDCONN; }
    return SDP_SETUP_PASSIVE;
}

// --- Direction ----------------------------------------------------------------------------

fn sdp_direction_text(dir: i64) -> const u8[:] {
    if dir == SDP_SENDONLY { return "sendonly"; }
    if dir == SDP_RECVONLY { return "recvonly"; }
    if dir == SDP_INACTIVE { return "inactive"; }
    return "sendrecv";
}

fn sdp_parse_direction(v: const u8[:]) -> i64 {
    if v == "sendrecv" { return SDP_SENDRECV; }
    if v == "sendonly" { return SDP_SENDONLY; }
    if v == "recvonly" { return SDP_RECVONLY; }
    if v == "inactive" { return SDP_INACTIVE; }
    return 0;
}

// A section's direction: its own attribute, else the session's, else
// sendrecv (RFC 8866 §6.7).
fn sdp_direction(d: const Sdp&, k: i64) -> i64 {
    var dir: i64 = 0;
    for l, i in d.lines {
        if l.media == k && l.typ == 'a' && dir == 0 { dir = sdp_parse_direction(sdp_line_text(d, i)); }
    }
    if dir == 0 && k >= 0 {
        for l, i in d.lines {
            if l.media == -1 && l.typ == 'a' && dir == 0 { dir = sdp_parse_direction(sdp_line_text(d, i)); }
        }
    }
    return if dir == 0 { SDP_SENDRECV } else { dir };
}

fn sdp_sends(dir: i64) -> bool { dir == SDP_SENDRECV || dir == SDP_SENDONLY }
fn sdp_receives(dir: i64) -> bool { dir == SDP_SENDRECV || dir == SDP_RECVONLY }

fn sdp_direction_of(send: bool, recv: bool) -> i64 {
    if send && recv { return SDP_SENDRECV; }
    if send { return SDP_SENDONLY; }
    if recv { return SDP_RECVONLY; }
    return SDP_INACTIVE;
}

// The direction an answer gives to an offered one, for a side that wants
// `wanted` (RFC 3264 §6.1): it sends only what the offerer receives, and
// receives only what the offerer sends.
fn sdp_answer_direction(offered: i64, wanted: i64) -> i64 {
    return sdp_direction_of(sdp_sends(wanted) && sdp_receives(offered), sdp_receives(wanted) && sdp_sends(offered));
}

// --- RTP: rtcp-mux, rtcp-rsize, codecs ----------------------------------------------------

fn sdp_rtcp_mux(d: const Sdp&, k: i64) -> bool { sdp_has_attribute(d, k, "rtcp-mux") }
fn sdp_rtcp_rsize(d: const Sdp&, k: i64) -> bool { sdp_has_attribute(d, k, "rtcp-rsize") }

let SDP_MAX_FEEDBACK = 8;

// A payload type's codec: its rtpmap, fmtp and rtcp-fb lines.
struct SdpCodec {
    payload_type: u8 = 0,
    name: u8[..32] = "",            // the encoding name as written; compared without case
    clock_rate: u32 = 0,
    channels: u32 = 0,              // the encoding parameters; 0 when not written
    fmtp: u8[..256] = "",           // the format parameters after the payload type
    rtcp_fb: u8[..64][..SDP_MAX_FEEDBACK] = [],    // each a=rtcp-fb value after the payload type
}

fn sdp_codec(payload_type: u8, name: const u8[:], clock_rate: u32, channels: u32, fmtp: const u8[:]) -> SdpCodec {
    var c = SdpCodec { payload_type: payload_type, clock_rate: clock_rate, channels: channels, .. };
    sdp_put_bounded(c.name, name);
    sdp_put_bounded(c.fmtp, fmtp);
    return c;
}

fn sdp_codec_add_feedback(c: SdpCodec&, fb: const u8[:]) {
    if c.rtcp_fb.len < c.rtcp_fb.cap && fb.len <= 64 { c.rtcp_fb.push(fb); }
}

// rtpmap: "<payload type> <encoding name>/<clock rate>[/<encoding parameters>]".
fn sdp_parse_rtpmap(v: const u8[:]) -> SdpCodec, bool {
    var c = SdpCodec { .. };
    let pt, rest, found = split_once(v, ' ');
    let p, ok = sdp_number(pt, 127);
    if !found || !ok { return c, false; }
    c.payload_type = p as! u8;
    let f = split(rest, '/');
    if f.len < 2 || f.len > 3 || !sdp_put_bounded(c.name, f[0]) || f[0].len == 0 { return c, false; }
    let rate, rok = sdp_number(f[1], 4294967295);
    if !rok { return c, false; }
    c.clock_rate = rate as! u32;
    if f.len == 3 {
        let ch, cok = sdp_number(f[2], 255);
        if !cok { return c, false; }
        c.channels = ch as! u32;
    }
    return c, true;
}

// The codec RFC 3551 gives a static payload type, for a section that
// lists one without an rtpmap.
fn sdp_static_codec(pt: i64) -> SdpCodec, bool {
    if pt == 0 { return sdp_codec(0, "PCMU", 8000, 0, ""), true; }
    if pt == 3 { return sdp_codec(3, "GSM", 8000, 0, ""), true; }
    if pt == 4 { return sdp_codec(4, "G723", 8000, 0, ""), true; }
    if pt == 8 { return sdp_codec(8, "PCMA", 8000, 0, ""), true; }
    if pt == 9 { return sdp_codec(9, "G722", 8000, 0, ""), true; }
    if pt == 13 { return sdp_codec(13, "CN", 8000, 0, ""), true; }
    if pt == 18 { return sdp_codec(18, "G729", 8000, 0, ""), true; }
    if pt == 34 { return sdp_codec(34, "H263", 90000, 0, ""), true; }
    return SdpCodec { .. }, false;
}

// The value of an attribute "<payload type> <rest>" for pt, as rest.
fn sdp_pt_value(v: const u8[:], pt: const u8[:]) -> const u8[:], bool {
    let p, rest, found = split_once(v, ' ');
    if p != pt { return "", false; }
    return rest, true;
}

// Section k's codecs, in the m= line's order: each payload type with its
// rtpmap (or RFC 3551's static assignment), fmtp and rtcp-fb ("*" ones
// too). A payload type with neither is left out.
fn sdp_codecs(d: const Sdp&, k: i64) -> SdpCodec[>..] {
    var cs: SdpCodec[>..] = [];
    for pt in words(sdp_media_formats(d, k)) {
        let n, ok = sdp_number(pt, 127);
        if !ok { continue; }
        var c, found = sdp_static_codec(n);
        var mapped = false;
        each_sdp_attribute(d, k, "rtpmap") {
            let m, mok = sdp_parse_rtpmap(it);
            if mok && !mapped && m.payload_type as i64 == n { c = m; found = true; mapped = true; }
        };
        if !found { continue; }
        var got_fmtp = false;
        each_sdp_attribute(d, k, "fmtp") {
            let v, vok = sdp_pt_value(it, pt);
            if vok && !got_fmtp { sdp_put_bounded(c.fmtp, v); got_fmtp = true; }
        };
        each_sdp_attribute(d, k, "rtcp-fb") {
            var v, vok = sdp_pt_value(it, pt);
            if !vok { v, vok = sdp_pt_value(it, "*"); }
            if vok { sdp_codec_add_feedback(c, v); }
        };
        cs.push(c);
    }
    return cs;
}

// The codec of a payload type in section k.
fn sdp_codec_for_payload_type(d: const Sdp&, k: i64, pt: u8) -> SdpCodec, bool {
    for c in sdp_codecs(d, k) { if c.payload_type == pt { return c, true; } }
    return SdpCodec { .. }, false;
}

// The first payload type in section k whose codec matches c.
fn sdp_payload_type_for_codec(d: const Sdp&, k: i64, c: const SdpCodec&) -> u8, bool {
    for x in sdp_codecs(d, k) { if sdp_codec_match(x, c) { return x.payload_type, true; } }
    return 0, false;
}

// Adds a codec to section k: its payload type on the m= line and its
// rtpmap, fmtp and rtcp-fb lines (pion's WithCodec).
fn sdp_add_codec(d: Sdp&, k: i64, c: const SdpCodec&) {
    let pt = str(c.payload_type);
    sdp_add_format(d, k, pt);
    var m: u8[>..] = [];
    format(m, pt, " ", c.name, "/", c.clock_rate);
    if c.channels > 0 { format(m, "/", c.channels); }
    sdp_add_attribute(d, k, "rtpmap", m);
    if c.fmtp.len > 0 { sdp_add_attribute(d, k, "fmtp", str(pt, " ", c.fmtp)); }
    for fb in c.rtcp_fb { sdp_add_attribute(d, k, "rtcp-fb", str(pt, " ", fb)); }
}

// An fmtp's value for key ("" and false if it has none); parameters are
// "key=value" separated by ';', keys without case.
fn sdp_fmtp_param(fmtp: const u8[:], key: const u8[:]) -> const u8[:], bool {
    for p in split(fmtp, ';') {
        let k, v, found = split_once(trim(p), '=');
        if found && sdp_equal_fold(trim(k), key) { return trim(v), true; }
    }
    return "", false;
}

fn sdp_fmtp_param_or(fmtp: const u8[:], key: const u8[:], dflt: const u8[:]) -> const u8[:] {
    let v, ok = sdp_fmtp_param(fmtp, key);
    return if ok { v } else { dflt };
}

// Whether two fmtps describe the same format, as pion's fmtp.Match
// decides: for H264, the same packetization-mode and the same profile
// (profile_idc and profile_iop; the level may differ); for VP9 and AV1,
// the same profile; for the others, every parameter both give is the
// same.
fn sdp_fmtp_match(name: const u8[:], a: const u8[:], b: const u8[:]) -> bool {
    if sdp_equal_fold(name, "H264") {
        if sdp_fmtp_param_or(a, "packetization-mode", "0") != sdp_fmtp_param_or(b, "packetization-mode", "0") { return false; }
        let pa, ha = sdp_fmtp_param(a, "profile-level-id");
        let pb, hb = sdp_fmtp_param(b, "profile-level-id");
        if !ha && !hb { return true; }
        if !ha || !hb || pa.len != 6 || pb.len != 6 { return false; }
        return sdp_equal_fold(pa[..4], pb[..4]);
    }
    if sdp_equal_fold(name, "VP9") { return sdp_fmtp_param_or(a, "profile-id", "0") == sdp_fmtp_param_or(b, "profile-id", "0"); }
    if sdp_equal_fold(name, "AV1") { return sdp_fmtp_param_or(a, "profile", "0") == sdp_fmtp_param_or(b, "profile", "0"); }
    for p in split(a, ';') {
        let k, v, found = split_once(trim(p), '=');
        if !found { continue; }
        let w, has = sdp_fmtp_param(b, trim(k));
        if has && !sdp_equal_fold(trim(v), w) { return false; }
    }
    return true;
}

// Whether two codecs are the same: name (without case), clock rate,
// channels (none written is one) and fmtp. rtx is matched by its apt
// elsewhere, so here only its name and clock rate count.
fn sdp_codec_match(a: const SdpCodec&, b: const SdpCodec&) -> bool {
    if !sdp_equal_fold(a.name, b.name) || a.clock_rate != b.clock_rate { return false; }
    if sdp_equal_fold(a.name, "rtx") { return true; }
    let ca = if a.channels == 0 { 1 } else { a.channels };
    let cb = if b.channels == 0 { 1 } else { b.channels };
    return ca == cb && sdp_fmtp_match(a.name, a.fmtp, b.fmtp);
}

// --- extmap (RFC 8285) --------------------------------------------------------------------

struct SdpExtmap {
    id: i64 = 0,                    // 1-14, or 256-4095 for the two-byte form
    direction: i64 = 0,             // 0 when not given
    uri: u8[..256] = "",
    attributes: u8[..256] = "",     // the extension attributes after the URI, as written
}

// "<id>[/<direction>] <uri>[ <attributes>]"
fn sdp_parse_extmap(v: const u8[:]) -> SdpExtmap, bool {
    var e = SdpExtmap { .. };
    let head, rest, found = split_once(v, ' ');
    if !found { return e, false; }
    let id, dir, has_dir = split_once(head, '/');
    let n, ok = sdp_number(id, 4095);
    if !ok || n < 1 { return e, false; }
    e.id = n;
    if has_dir {
        e.direction = sdp_parse_direction(dir);
        if e.direction == 0 { return e, false; }
    }
    let uri, attrs, has_attrs = split_once(rest, ' ');
    if uri.len == 0 || !sdp_put_bounded(e.uri, uri) || !sdp_put_bounded(e.attributes, attrs) { return e, false; }
    return e, true;
}

fn sdp_format_extmap(out: u8[>..]&, e: const SdpExtmap&) {
    format(out, e.id);
    if e.direction != 0 { format(out, "/", sdp_direction_text(e.direction)); }
    format(out, " ", e.uri);
    if e.attributes.len > 0 { format(out, " ", e.attributes); }
}

fn sdp_extmap(id: i64, uri: const u8[:]) -> SdpExtmap {
    var e = SdpExtmap { id: id, .. };
    sdp_put_bounded(e.uri, uri);
    return e;
}

// A section's extmaps; false if one of them is malformed.
fn sdp_extmaps(d: const Sdp&, k: i64) -> SdpExtmap[>..], bool {
    var es: SdpExtmap[>..] = [];
    var ok = true;
    each_sdp_attribute(d, k, "extmap") {
        let e, good = sdp_parse_extmap(it);
        if good { es.push(e); } else { ok = false; }
    };
    return es, ok;
}

fn sdp_add_extmap(d: Sdp&, k: i64, e: const SdpExtmap&) {
    var v: u8[>..] = [];
    sdp_format_extmap(v, e);
    sdp_add_attribute(d, k, "extmap", v);
}

// --- ssrc, ssrc-group (RFC 5576) and msid (RFC 8830) --------------------------------------

struct SdpSsrc {
    ssrc: u32 = 0,
    attribute: u8[..64] = "",       // cname, msid, ...
    value: u8[..256] = "",          // "" for an attribute without one
}

// "<ssrc> <attribute>[:<value>]"
fn sdp_parse_ssrc(v: const u8[:]) -> SdpSsrc, bool {
    var s = SdpSsrc { .. };
    let id, rest, found = split_once(v, ' ');
    let n, ok = sdp_number(id, 4294967295);
    if !found || !ok { return s, false; }
    s.ssrc = n as! u32;
    let a, value, has_value = split_once(rest, ':');
    if !sdp_is_token(a) || !sdp_put_bounded(s.attribute, a) || !sdp_put_bounded(s.value, value) { return s, false; }
    return s, true;
}

fn sdp_ssrcs(d: const Sdp&, k: i64) -> SdpSsrc[>..], bool {
    var ss: SdpSsrc[>..] = [];
    var ok = true;
    each_sdp_attribute(d, k, "ssrc") {
        let s, good = sdp_parse_ssrc(it);
        if good { ss.push(s); } else { ok = false; }
    };
    return ss, ok;
}

// A section's distinct SSRCs, in the order they first come.
fn sdp_ssrc_ids(d: const Sdp&, k: i64) -> u32[>..] {
    var ids: u32[>..] = [];
    for s in sdp_ssrcs(d, k) { if !contains(ids, s.ssrc) { ids.push(s.ssrc); } }
    return ids;
}

fn sdp_add_ssrc(d: Sdp&, k: i64, ssrc: u32, attribute: const u8[:], value: const u8[:]) {
    var v: u8[>..] = [];
    format(v, ssrc, " ", attribute);
    if value.len > 0 { format(v, ":", value); }
    sdp_add_attribute(d, k, "ssrc", v);
}

struct SdpSsrcGroup {
    semantics: u8[..16] = "",       // FID, SIM, FEC-FR, ...
    ssrcs: u32[..16] = [],
}

// "<semantics> <ssrc> ..."
fn sdp_parse_ssrc_group(v: const u8[:]) -> SdpSsrcGroup, bool {
    var g = SdpSsrcGroup { .. };
    let f = split(v, ' ');
    if f.len < 1 || !sdp_is_token(f[0]) || !sdp_put_bounded(g.semantics, f[0]) || f.len - 1 > g.ssrcs.cap { return g, false; }
    for i in 1..f.len {
        let n, ok = sdp_number(f[i], 4294967295);
        if !ok { return g, false; }
        g.ssrcs.push(n as! u32);
    }
    return g, true;
}

fn sdp_ssrc_groups(d: const Sdp&, k: i64) -> SdpSsrcGroup[>..], bool {
    var gs: SdpSsrcGroup[>..] = [];
    var ok = true;
    each_sdp_attribute(d, k, "ssrc-group") {
        let g, good = sdp_parse_ssrc_group(it);
        if good { gs.push(g); } else { ok = false; }
    };
    return gs, ok;
}

fn sdp_add_ssrc_group(d: Sdp&, k: i64, semantics: const u8[:], ssrcs: const u32[:]) {
    var v: u8[>..] = [];
    v.append(semantics);
    for s in ssrcs { format(v, " ", s); }
    sdp_add_attribute(d, k, "ssrc-group", v);
}

// A section's first a=msid: the stream id and the track id ("" if not
// given), and whether there is one.
fn sdp_msid(d: const Sdp&, k: i64) -> const u8[:], const u8[:], bool {
    let v, ok = sdp_attribute(d, k, "msid");
    if !ok { return "", "", false; }
    let stream, track, has_track = split_once(v, ' ');
    return stream, track, true;
}

// --- SCTP (RFC 8841) ----------------------------------------------------------------------

// The section's SCTP port: a=sctp-port, else the port of an older
// a=sctpmap; -1 if neither.
fn sdp_sctp_port(d: const Sdp&, k: i64) -> i64 {
    let v, ok = sdp_attribute(d, k, "sctp-port");
    if ok {
        let n, nok = sdp_number(v, 65535);
        return if nok { n } else { -1 };
    }
    let m, mok = sdp_attribute(d, k, "sctpmap");
    if mok {
        let p, rest, found = split_once(m, ' ');
        let n, nok = sdp_number(p, 65535);
        return if nok { n } else { -1 };
    }
    return -1;
}

// a=max-message-size; RFC 8841 §6.1's 65536 when not given, 0 for no limit.
fn sdp_max_message_size(d: const Sdp&, k: i64) -> i64 {
    let v, ok = sdp_attribute(d, k, "max-message-size");
    if !ok { return 65536; }
    let n, nok = sdp_number(v, 0x7fffffffffffffff);
    return if nok { n } else { 65536 };
}

// --- JSEP: offers and answers (RFC 9429) ----------------------------------------------------

// What both sides of the transport put in every section: ICE's
// credentials and options, the DTLS certificate's fingerprints, and the
// DTLS role an offer gives (actpass) or an answer prefers when offered
// actpass (active, or passive).
struct SdpTransport {
    ice_ufrag: u8[..256] = "",
    ice_pwd: u8[..256] = "",
    ice_lite: bool = false,
    trickle: bool = true,           // a=ice-options:trickle
    fingerprints: SdpFingerprint[..4] = [],
    setup: i64 = SDP_SETUP_ACTPASS,
    end_of_candidates: bool = false,    // the candidates given are all there are
}

// One media section of an offer, or what an answer accepts for an
// offered section: kind "audio", "video" or "application" (a data
// channel). An answer takes the section with the offered mid, else the
// first unused one of the offered kind.
struct SdpSection {
    kind: u8[..16] = "",
    mid: u8[..32] = "",
    direction: i64 = SDP_SENDRECV,  // what this side wants
    codecs: SdpCodec[..16] = [],    // audio and video, in order of preference
    extmaps: SdpExtmap[..16] = [],
    stream_id: u8[..64] = "",       // a=msid:<stream_id> <track_id>, when sending
    track_id: u8[..64] = "",
    ssrc: u32 = 0,                  // when sending: a=ssrc ... cname
    rtx_ssrc: u32 = 0,              // and its retransmission SSRC (a=ssrc-group:FID)
    cname: u8[..64] = "",
    sctp_port: i64 = 5000,          // application
    max_message_size: i64 = 262144, // application; 0: no limit
}

fn sdp_new_section(kind: const u8[:], mid: const u8[:]) -> SdpSection {
    var s = SdpSection { .. };
    sdp_put_bounded(s.kind, kind);
    sdp_put_bounded(s.mid, mid);
    return s;
}

let SDP_PROTO_RTP = "UDP/TLS/RTP/SAVPF";
let SDP_PROTO_SCTP = "UDP/DTLS/SCTP";

// The attributes every section carries (RFC 9429 §5.2.1): setup, mid,
// ICE's credentials and options, fingerprints.
fn sdp_put_transport(d: Sdp&, k: i64, t: const SdpTransport&, setup: i64, mid: const u8[:]) {
    sdp_add_attribute(d, k, "setup", sdp_setup_text(setup));
    if mid.len > 0 { sdp_add_attribute(d, k, "mid", mid); }
    if t.ice_ufrag.len > 0 { sdp_add_attribute(d, k, "ice-ufrag", t.ice_ufrag); }
    if t.ice_pwd.len > 0 { sdp_add_attribute(d, k, "ice-pwd", t.ice_pwd); }
    if t.trickle { sdp_add_attribute(d, k, "ice-options", "trickle"); }
    for f in t.fingerprints { sdp_add_fingerprint(d, k, f); }
}

fn sdp_put_candidates(d: Sdp&, k: i64, t: const SdpTransport&, candidates: const SdpCandidate[:]) {
    for c in candidates { sdp_add_candidate(d, k, c); }
    if t.end_of_candidates { sdp_add_flag(d, k, "end-of-candidates"); }
}

// The sender's lines: a=msid, a=ssrc cname (and msid), and the FID group
// with its retransmission SSRC.
fn sdp_put_sender(d: Sdp&, k: i64, s: const SdpSection&) {
    if s.stream_id.len > 0 || s.track_id.len > 0 {
        let stream = if s.stream_id.len > 0 { s.stream_id[..] } else { "-" };
        sdp_add_attribute(d, k, "msid", str(stream, " ", s.track_id));
    }
    if s.ssrc == 0 { return; }
    if s.rtx_ssrc != 0 {
        let both: u32[2] = [s.ssrc, s.rtx_ssrc];
        sdp_add_ssrc_group(d, k, "FID", both);
    }
    let cname = if s.cname.len > 0 { s.cname[..] } else { "-" };
    sdp_add_ssrc(d, k, s.ssrc, "cname", cname);
    if s.rtx_ssrc != 0 { sdp_add_ssrc(d, k, s.rtx_ssrc, "cname", cname); }
}

// An offer with the sections given, in that order, all in one BUNDLE
// group (RFC 9429 §5.2.1). The offer and SDP_OK; SDP_ERR_MEDIA for an
// audio or video section without codecs, SDP_ERR_TOO_BIG.
fn sdp_create_offer(session_id: u64, version: u64, t: const SdpTransport&, sections: const SdpSection[:],
                    candidates: const SdpCandidate[:]) -> Sdp, i64 {
    var d = sdp_new(session_id, version);
    for s in sections { if s.kind != "application" && s.codecs.len == 0 { return d, SDP_ERR_MEDIA; } }
    if t.ice_lite { sdp_add_flag(d, -1, "ice-lite"); }
    var group: u8[>..] = [];
    group.append("BUNDLE");
    for s in sections { if s.mid.len > 0 { format(group, " ", s.mid); } }
    sdp_add_attribute(d, -1, "group", group);
    for s in sections {
        let app = s.kind == "application";
        let k = sdp_add_media(d, s.kind, 9, if app { SDP_PROTO_SCTP } else { SDP_PROTO_RTP }, if app { "webrtc-datachannel" } else { "" });
        if k < 0 { break; }
        sdp_put_transport(d, k, t, SDP_SETUP_ACTPASS, s.mid);
        if app {
            sdp_add_attribute(d, k, "sctp-port", str(s.sctp_port));
            if s.max_message_size != 65536 { sdp_add_attribute(d, k, "max-message-size", str(s.max_message_size)); }
        } else {
            for e in s.extmaps { sdp_add_extmap(d, k, e); }
            sdp_add_flag(d, k, sdp_direction_text(s.direction));
            sdp_add_flag(d, k, "rtcp-mux");
            sdp_add_flag(d, k, "rtcp-rsize");
            for c in s.codecs { sdp_add_codec(d, k, c); }
            if sdp_sends(s.direction) { sdp_put_sender(d, k, s); }
        }
        sdp_put_candidates(d, k, t, candidates);
    }
    return d, if d.overflow { SDP_ERR_TOO_BIG } else { SDP_OK };
}

// Whether an offered section is one this module answers: RTP over DTLS-SRTP
// (UDP/TLS/RTP/SAVPF, TCP/TLS/RTP/SAVPF) or a data channel over SCTP
// over DTLS (UDP/DTLS/SCTP, TCP/DTLS/SCTP with webrtc-datachannel).
fn sdp_answerable(d: const Sdp&, k: i64) -> bool {
    let proto = sdp_media_proto(d, k);
    if sdp_media_kind(d, k) == "application" {
        return (proto == "UDP/DTLS/SCTP" || proto == "TCP/DTLS/SCTP") && sdp_media_formats(d, k) == "webrtc-datachannel";
    }
    return proto == "UDP/TLS/RTP/SAVPF" || proto == "TCP/TLS/RTP/SAVPF" || proto == "UDP/TLS/RTP/SAVP" || proto == "TCP/TLS/RTP/SAVP";
}

// The rtcp-fb values both a and b list.
fn sdp_common_feedback(c: SdpCodec&, a: const SdpCodec&, b: const SdpCodec&) {
    c.rtcp_fb.clear();
    for x in a.rtcp_fb {
        for y in b.rtcp_fb {
            if sdp_equal_fold(trim(x), trim(y)) { sdp_codec_add_feedback(c, x); break; }
        }
    }
}

// The codecs an answer gives: each local codec, in the local order,
// that matches one offered, with the offer's payload type, the local
// fmtp and the feedback both list; an offered rtx goes after the codec
// its apt names, when that one is accepted and rtx is local too.
fn sdp_answer_codecs(offered: const SdpCodec[:], local: const SdpCodec[:]) -> SdpCodec[>..] {
    var out: SdpCodec[>..] = [];
    var used: u8[>..] = [];
    for l in local {
        if sdp_equal_fold(l.name, "rtx") { continue; }
        for o in offered {
            if contains(used, o.payload_type) || !sdp_codec_match(o, l) { continue; }
            var c = l;
            c.payload_type = o.payload_type;
            sdp_common_feedback(c, o, l);
            out.push(c);
            used.push(o.payload_type);
            // Its rtx.
            for r in offered {
                if !sdp_equal_fold(r.name, "rtx") { continue; }
                let apt = sdp_fmtp_param_or(r.fmtp, "apt", "");
                if apt != str(o.payload_type) { continue; }
                for lr in local {
                    if sdp_equal_fold(lr.name, "rtx") && lr.clock_rate == r.clock_rate {
                        var x = r;
                        sdp_common_feedback(x, r, lr);
                        out.push(x);
                        break;
                    }
                }
                break;
            }
            break;
        }
    }
    return out;
}

// The local section that answers offered section k: the one of its kind
// with its mid, else the first unused one of its kind; -1 if none.
fn sdp_pick_section(offer: const Sdp&, k: i64, local: const SdpSection[:], taken: const bool[:]) -> i64 {
    let mid = sdp_mid(offer, k);
    let kind = sdp_media_kind(offer, k);
    if mid.len > 0 { for s, i in local { if !taken[i] && s.mid == mid && s.kind == kind { return i; } } }
    for s, i in local { if !taken[i] && s.kind == kind { return i; } }
    return -1;
}

// Section k rejected: port 0, the offered proto and first format, the mid.
fn sdp_put_rejected(d: Sdp&, offer: const Sdp&, k: i64) {
    let fs = words(sdp_media_formats(offer, k));
    let first = if fs.len > 0 { fs[0] } else { "0" };
    let m = sdp_add_media(d, sdp_media_kind(offer, k), 0, sdp_media_proto(offer, k), first);
    if m < 0 { return; }
    let mid = sdp_mid(offer, k);
    if mid.len > 0 { sdp_add_attribute(d, m, "mid", mid); }
}

// An answer to an offer (RFC 9429 §5.3.1): a section for each offered
// one, in order. A section is accepted when local has one for it (by mid
// or kind) and, for RTP, a codec in common; the rest, and the sections
// the offer itself rejected, get port 0. The DTLS role answers the
// offer's (t.setup chooses active or passive for actpass), the direction
// answers the offered one, and the BUNDLE group keeps the offer's mids
// that were accepted. The answer and SDP_OK, or SDP_ERR_TOO_BIG.
fn sdp_create_answer(offer: const Sdp&, session_id: u64, version: u64, t: const SdpTransport&,
                     local: const SdpSection[:], candidates: const SdpCandidate[:]) -> Sdp, i64 {
    var d = sdp_new(session_id, version);
    if t.ice_lite { sdp_add_flag(d, -1, "ice-lite"); }
    var taken: bool[>..] = [];
    for s in local { taken.push(false); }
    var accepted: bool[>..] = [];
    for k in offer.media_count {
        var pick: i64 = -1;
        if sdp_media_port(offer, k) != 0 && sdp_answerable(offer, k) { pick = sdp_pick_section(offer, k, local, taken); }
        var codecs: SdpCodec[>..] = [];
        let app = sdp_media_kind(offer, k) == "application";
        if pick >= 0 && !app {
            let s = local[pick];
            codecs = sdp_answer_codecs(sdp_codecs(offer, k), s.codecs);
            if codecs.len == 0 { pick = -1; }
        }
        accepted.push(pick >= 0);
        if pick < 0 { sdp_put_rejected(d, offer, k); continue; }
        taken[pick] = true;
        let s = local[pick];
        let m = sdp_add_media(d, sdp_media_kind(offer, k), 9, sdp_media_proto(offer, k), if app { "webrtc-datachannel" } else { "" });
        if m < 0 { break; }
        sdp_put_transport(d, m, t, sdp_answer_setup(sdp_setup(offer, k), t.setup), sdp_mid(offer, k));
        if app {
            sdp_add_attribute(d, m, "sctp-port", str(s.sctp_port));
            if s.max_message_size != 65536 { sdp_add_attribute(d, m, "max-message-size", str(s.max_message_size)); }
        } else {
            let offered_ext, eok = sdp_extmaps(offer, k);
            for e in offered_ext {
                for l in s.extmaps { if l.uri == e.uri { let x = sdp_extmap(e.id, e.uri); sdp_add_extmap(d, m, x); break; } }
            }
            let dir = sdp_answer_direction(sdp_direction(offer, k), s.direction);
            sdp_add_flag(d, m, sdp_direction_text(dir));
            if sdp_rtcp_mux(offer, k) { sdp_add_flag(d, m, "rtcp-mux"); }
            if sdp_rtcp_rsize(offer, k) { sdp_add_flag(d, m, "rtcp-rsize"); }
            for c in codecs { sdp_add_codec(d, m, c); }
            if sdp_sends(dir) { sdp_put_sender(d, m, s); }
        }
        sdp_put_candidates(d, m, t, candidates);
    }
    // The BUNDLE group: the offer's, less what was rejected.
    let mids, has_bundle = sdp_bundle_group(offer);
    if has_bundle {
        var group: u8[>..] = [];
        group.append("BUNDLE");
        for mid in mids {
            let k = sdp_media_by_mid(offer, mid);
            if k >= 0 && accepted[k] { format(group, " ", mid); }
        }
        if group.len > 6 { sdp_add_attribute(d, -1, "group", group); }
    }
    return d, if d.overflow { SDP_ERR_TOO_BIG } else { SDP_OK };
}
