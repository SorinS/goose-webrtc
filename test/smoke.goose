// The package builds, and goose-crypto and goose-net are reachable.

import std;
import webrtc from "..";
import crypto from "SorinS/goose-crypto@v0.9.8";
import net from "SorinS/goose-net@v0.9.8";
import crypto.bignum.sha256;

fn main() {
    let d = bignum::sha256("abc");
    print(d.len, "\n");
}
