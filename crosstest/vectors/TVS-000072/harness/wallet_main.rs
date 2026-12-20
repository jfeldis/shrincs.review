//! TVS-000072 wallet lane — TASK-116139. Runs the wallet crate (bdk_shrincs, shrincsnet/bdk-dev
//! 88a2202a, crates/shrincs blobs verified exact: wots.rs 3b0d213e, hash.rs 12023b83, lib.rs
//! c5267090) on the probes in probes.txt. One output line per probe: <id>|<observed>. The crate's
//! public `internals` API is used as is; no crate source is modified (no shim needed — the wallet
//! exports wots_tw_message_to_indexes, wots_tw_pubkey_from_sig and wots_tw_pubkey_gen publicly).

use bdk_shrincs::internals::{self, Hasher};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
fn node(s: &str) -> Result<internals::Node, String> {
    let v = unhex(s);
    <[u8; 16]>::try_from(v.as_slice()).map_err(|_| format!("not expressible: a {}-byte value where the crate takes Node ([u8; 16])", v.len()))
}

fn main() {
    let text = std::fs::read_to_string("probes.txt").expect("probes.txt");
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split('|').collect();
        let (id, op) = (f[0], f[1]);
        let out = match op {
            "twmap" => {
                let m = match node(f[2]) { Ok(m) => m, Err(e) => { println!("{id}|wallet|{e}"); continue } };
                let ix = internals::wots_tw_message_to_indexes(&m);
                format!("wallet|{}", ix.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(","))
            }
            "twpkfromsig" => {
                let sig = unhex(f[2]);
                let m = match node(f[3]) { Ok(m) => m, Err(e) => { println!("{id}|wallet|{e}"); continue } };
                let pks = match node(f[4]) { Ok(p) => p, Err(e) => { println!("{id}|wallet|{e}"); continue } };
                let (layer, tree, kp) = (f[5].parse::<u8>().unwrap(), f[6].parse::<u64>().unwrap(), f[7].parse::<u32>().unwrap());
                let h = Hasher::new(&pks);
                let pk = internals::wots_tw_pubkey_from_sig(&h, &sig, &m, layer, tree, kp);
                format!("wallet|{}", hex(&pk))
            }
            "twpkgen" => {
                let sk = match node(f[2]) { Ok(s) => s, Err(e) => { println!("{id}|wallet|{e}"); continue } };
                let pks = match node(f[3]) { Ok(p) => p, Err(e) => { println!("{id}|wallet|{e}"); continue } };
                let (layer, tree, kp) = (f[4].parse::<u8>().unwrap(), f[5].parse::<u64>().unwrap(), f[6].parse::<u32>().unwrap());
                let h = Hasher::new(&pks);
                let pk = internals::wots_tw_pubkey_gen(&h, &sk, layer, tree, kp);
                format!("wallet|{}", hex(&pk))
            }
            _ => format!("wallet|unknown op {op}", ),
        };
        println!("{id}|{out}");
    }
}
