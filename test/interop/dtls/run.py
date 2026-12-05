#!/usr/bin/env python3
"""webrtc.dtls against pion/dtls v3, over UDP on 127.0.0.1 (ports
42100-42199): test/interop_dtls.goose as client and as server, against
this directory's Go program as the other side, for each suite, each
group, each SRTP profile and a small MTU (fragmented handshake). A case
passes when both sides finish, each checked the other's fingerprint, and
both print the same suite, profile and SRTP keying material.

    python3 test/interop/dtls/run.py [--goose PATH] [--quick]

Needs Go (go.mod pins pion/dtls/v3) and the goose compiler (--goose, else
$GOOSE, else ../goose.git/build/goose beside the repository).
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))


def find_goose(arg):
    for cand in [arg, os.environ.get("GOOSE"), shutil.which("goose"),
                 os.path.join(ROOT, "..", "goose.git", "build", "goose")]:
        if cand and os.path.isfile(cand):
            return cand
    sys.exit("no goose compiler found: pass --goose or set GOOSE")


def lines(text, prefix):
    return [l for l in text.splitlines() if l.startswith(prefix)]


def run_case(goose_bin, pion_bin, work, port, goose_side, suite, group, srtp, mtu):
    s_fp = os.path.join(work, f"{port}-s.fp")
    c_fp = os.path.join(work, f"{port}-c.fp")
    for f in (s_fp, c_fp):
        if os.path.exists(f):
            os.remove(f)
    g_args = [goose_bin, goose_side, str(port), suite, group, srtp]
    p_args = [pion_bin, "-port", str(port), "-suite", suite, "-group", group, "-srtp", srtp]
    if goose_side == "server":
        g_args += [s_fp, c_fp]
        p_args += ["-mode", "client", "-fp-out", c_fp, "-peer-fp", s_fp]
    else:
        g_args += [c_fp, s_fp]
        p_args += ["-mode", "server", "-fp-out", s_fp, "-peer-fp", c_fp]
    if mtu:
        g_args.append(str(mtu))
        p_args += ["-mtu", str(mtu)]
    first, second = (g_args, p_args) if goose_side == "server" else (p_args, g_args)
    a = subprocess.Popen(first, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(0.5)
    try:
        b = subprocess.run(second, capture_output=True, text=True, timeout=40)
        out_b = b.stdout + b.stderr
        out_a, _ = a.communicate(timeout=40)
    except subprocess.TimeoutExpired:
        a.kill()
        return False, "timeout", "", ""
    out_g, out_p = (out_a, out_b) if goose_side == "server" else (out_b, out_a)
    ok = (a.returncode == 0 and b.returncode == 0 and
          "done" in out_g and "done" in out_p and
          lines(out_g, "peer fingerprint ok") and lines(out_p, "peer fingerprint ok") and
          lines(out_g, "srtp ") == lines(out_p, "srtp ") and lines(out_g, "srtp ") and
          lines(out_g, "suite ") == lines(out_p, "suite "))
    srtp_line = (lines(out_g, "suite ") or ["?"])[0] + " " + (lines(out_g, "srtp ") or ["?"])[0]
    return ok, srtp_line, out_g, out_p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--goose")
    ap.add_argument("--quick", action="store_true", help="one case per suite, both ways")
    args = ap.parse_args()
    goose = find_goose(args.goose)
    work = tempfile.mkdtemp(prefix="dtls-interop-")
    pion_bin = os.path.join(work, "piondtls")
    goose_bin = os.path.join(work, "gdtls")
    subprocess.run(["go", "build", "-o", pion_bin, "."], cwd=HERE, check=True)
    r = subprocess.run([goose, "build", "-o", goose_bin, "interop_dtls.goose"], cwd=os.path.join(ROOT, "test"),
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(r.stdout + r.stderr)

    cases = []
    for side in ("client", "server"):
        for suite in ("aes128", "aes256", "chacha"):
            groups = ("x25519",) if args.quick else ("x25519", "p256", "p384")
            for group in groups:
                cases.append((side, suite, group, "all", 0))
        if not args.quick:
            for srtp in ("gcm128", "gcm256", "sha1_80", "sha1_32"):
                cases.append((side, "aes128", "p256", srtp, 0))
            cases.append((side, "aes128", "x25519", "all", 300))
    port = 42100
    failed = 0
    for side, suite, group, srtp, mtu in cases:
        ok, info, out_g, out_p = run_case(goose_bin, pion_bin, work, port, side, suite, group, srtp, mtu)
        label = f"goose {side:6} {suite:6} {group:6} srtp={srtp:7} mtu={mtu or 'default'}"
        print(("ok    " if ok else "FAIL  ") + label + "  " + info)
        if not ok:
            failed += 1
            print("      goose: " + out_g.strip().replace("\n", "\n             "))
            print("      pion:  " + out_p.strip().replace("\n", "\n             "))
        port += 1
    print(f"\n{len(cases) - failed} passed, {failed} failed")
    shutil.rmtree(work, ignore_errors=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
