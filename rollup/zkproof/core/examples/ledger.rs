//! Native run of the guest's code, used as the ledger by the Python side (`bridge/ledger.py::run_program`):
//! `ledger <input.bin | ->` prints T_rest, th, pi, the DA blob, the payouts and the request results as JSON, or the
//! rejection.
use bridge_core::{parse, run_program};
use std::io::Read;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: ledger <input.bin | ->");
    let mut input = Vec::new();
    if path == "-" {
        std::io::stdin().read_to_end(&mut input).expect("read stdin");
    } else {
        input = std::fs::read(&path).expect("read input");
    }
    match parse(&input).and_then(|b| run_program(&b)) {
        Ok(t) => {
            let honoured: Vec<&str> = t.honoured.iter().map(|&h| if h { "true" } else { "false" }).collect();
            println!(
                r#"{{"ok":true,"t_rest":"{}","th":"{}","pi":"{}","da":"{}","payouts":"{}","honoured":[{}]}}"#,
                hex(&t.t_rest),
                hex(&t.th),
                hex(&t.pi),
                hex(&t.da),
                hex(&t.payouts),
                honoured.join(",")
            );
        }
        Err(r) => println!(r#"{{"ok":false,"error":"{}"}}"#, r.0),
    }
}
