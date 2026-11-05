//! `bridge-host id | exec <input.bin> [hints.bin] | hints <input.bin> | prove <input.bin> <out-dir> [params.json]
//!  | agg-id | agg-exec <claims.bin> | agg-prove <out-dir> <params.json|stock> <input.bin>...`
//!
//! * `id`: the guest's image ID (the claim's `pre` digest, as the settle leaves embed it).
//! * `exec`: runs the guest in the executor only (no proof) and prints one JSON line: the journal,
//!   user/total cycles and segments, or the guest's rejection. The lift_x hints are computed natively
//!   (`bridge_core::hints`) unless a file gives them (the difftest's wrong hints).
//! * `hints`: prints the hints as hex.
//! * `prove`: proves the session segment by segment, lifts and joins them, and re-proves the succinct
//!   receipt under the `sha-256-padded` suite (`recursion::identity_sha256_padded`), the shape the GSR
//!   verifier accepts. Verifies it natively and writes `receipt.json`, `seal.bin`, `journal.bin` and
//!   `stats.json` in the format of privacy-rollup's `settle prove` (read by `risc0-succinct/tools`).
//!   With `params.json` (branch scale: `fri-params.json`) only that last proof runs under those FRI
//!   parameters and hash suite (`identity_sha256_padded_with`, risc0-param); segments, lift and join stay stock,
//!   so the inner control root is unchanged. The receipt must then fail native verification under stock parameters.
//! * `agg-id`, `agg-exec <claims.bin>`, `agg-prove <out-dir> <params.json|stock> <input.bin>...`: the shared verifier's
//!   aggregation guest (`methods/guest/src/bin/aggregate.rs`, gsr-bridge SPEC §5.1). `agg-exec` runs it on records
//!   program_id ‖ pi, each an unresolved assumption. `agg-prove` proves each settlement input (succinct, stock),
//!   proves the aggregation with those receipts as assumptions (resolved into one succinct receipt) and writes its
//!   padded receipt as `prove` does, under the given parameters.
use std::{fs, path::Path, time::Instant};

use anyhow::{bail, ensure, Context, Result};
use bridge_methods::{AGGREGATE_ELF, AGGREGATE_ID, BRIDGE_TRANSITION_ELF, BRIDGE_TRANSITION_ID};
use risc0_zkp::fri_params::{self, FriParams};
use risc0_zkvm::{
    get_prover_server, recursion,
    sha::{Digest, Digestible},
    Assumption, AssumptionReceipt, ExecutorEnv, ExecutorImpl, InnerReceipt, MaybePruned, Output, ProverOpts, Receipt,
    ReceiptClaim, SuccinctReceipt, SuccinctReceiptVerifierParameters, VerifierContext,
};

/// The prover that runs: "metal" on an Apple GPU, unless `RISC0_PROVER_HAL=cpu` or the build has no Metal kernels.
fn prover_hal() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    if risc0_zkp::hal::metal::selected() {
        return "metal";
    }
    "cpu"
}

fn image_id() -> String {
    hex::encode(Digest::from(BRIDGE_TRANSITION_ID))
}

fn env(input: &[u8], hints: &[u8]) -> Result<ExecutorEnv<'static>> {
    ExecutorEnv::builder().write_frame(input).write_frame(hints).build()
}

fn hints(input: &[u8]) -> Vec<u8> {
    bridge_core::hints(input).concat()
}

fn receipt_json(
    receipt: &SuccinctReceipt<ReceiptClaim>,
    params: &SuccinctReceiptVerifierParameters,
    journal: &[u8],
) -> Result<serde_json::Value> {
    let claim = receipt.claim.as_value()?;
    let output = claim.output.as_value()?.as_ref().context("claim has no output")?;
    let (sys_exit, user_exit) = claim.exit_code.into_pair();
    Ok(serde_json::json!({
        "hashfn": receipt.hashfn,
        "control_id": receipt.control_id.to_string(),
        "control_inclusion_proof": {
            "index": receipt.control_inclusion_proof.index,
            "digests": receipt.control_inclusion_proof.digests.iter().map(|d| d.to_string()).collect::<Vec<_>>(),
        },
        "control_root": params.control_root.to_string(),
        "inner_control_root": params.inner_control_root.map(|d| d.to_string()),
        "proof_system_info": std::str::from_utf8(&params.proof_system_info.0)?,
        "circuit_info": std::str::from_utf8(&params.circuit_info.0)?,
        "verifier_parameters": receipt.verifier_parameters.to_string(),
        "claim_digest": receipt.claim.digest().to_string(),
        "claim": {
            "input": claim.input.digest().to_string(),
            "pre": claim.pre.digest().to_string(),
            "post": claim.post.digest().to_string(),
            "sys_exit": sys_exit,
            "user_exit": user_exit,
            "output": claim.output.digest().to_string(),
            "journal_digest": output.journal.digest().to_string(),
            "assumptions_digest": output.assumptions.digest().to_string(),
        },
        "journal": hex::encode(journal),
    }))
}

fn agg_env(claims: &[u8], assumptions: Vec<AssumptionReceipt>) -> Result<ExecutorEnv<'static>> {
    let mut b = ExecutorEnv::builder();
    b.write_frame(claims);
    for a in assumptions {
        b.add_assumption(a);
    }
    b.build()
}

fn exec(input: &[u8], hints: &[u8]) -> Result<serde_json::Value> {
    run_exec(env(input, hints)?, BRIDGE_TRANSITION_ELF)
}

fn agg_exec(claims: &[u8]) -> Result<serde_json::Value> {
    let assumptions = claims
        .chunks_exact(64)
        .map(|r| Ok(ReceiptClaim::ok(Digest::try_from(&r[..32])?, r[32..].to_vec()).into()))
        .collect::<Result<Vec<_>>>()?;
    run_exec(agg_env(claims, assumptions)?, AGGREGATE_ELF)
}

fn run_exec(env: ExecutorEnv<'static>, elf: &[u8]) -> Result<serde_json::Value> {
    let t = Instant::now();
    Ok(match ExecutorImpl::from_elf(env, elf)?.run() {
        Ok(session) => serde_json::json!({
            "ok": true,
            "journal": hex::encode(&session.journal.as_ref().context("no journal")?.bytes),
            "cycles_user": session.user_cycles,
            "cycles_total": session.total_cycles,
            "segments": session.segments.len(),
            "execute_seconds": t.elapsed().as_secs_f64(),
        }),
        Err(e) => serde_json::json!({ "ok": false, "error": format!("{e:#}") }),
    })
}

fn read_params(path: &Path) -> Result<(String, FriParams)> {
    let v: serde_json::Value = serde_json::from_slice(&fs::read(path)?)?;
    let s = fri_params::STOCK;
    let get = |k: &str, d: usize| v.get(k).and_then(serde_json::Value::as_u64).map_or(d, |x| x as usize);
    let p = FriParams {
        queries: get("queries", s.queries),
        log_inv_rate: get("log_inv_rate", s.log_inv_rate),
        fri_fold_po2: get("fri_fold_po2", s.fri_fold_po2),
        fri_min_degree: get("fri_min_degree", s.fri_min_degree),
        pow_bits: get("pow_bits", s.pow_bits),
        cap_log: get("cap_log", s.cap_log),
    };
    let hashfn = v.get("hashfn").and_then(serde_json::Value::as_str).unwrap_or("sha-256-padded").to_string();
    Ok((hashfn, p))
}

fn verify(
    receipt: &SuccinctReceipt<ReceiptClaim>,
    params: &SuccinctReceiptVerifierParameters,
    journal: &[u8],
    image: Digest,
) -> Result<()> {
    let vctx = VerifierContext::empty()
        .with_suites(VerifierContext::default_hash_suites())
        .with_succinct_verifier_parameters(params.clone());
    Receipt::new(InnerReceipt::Succinct(receipt.clone()), journal.to_vec())
        .verify_with_context(&vctx, image)
        .map_err(Into::into)
}

fn prove(input: &[u8], out: &Path, params_path: Option<&Path>) -> Result<()> {
    fs::create_dir_all(out)?;
    let ctx = VerifierContext::default();
    let t = Instant::now();
    let session = ExecutorImpl::from_elf(env(input, &hints(input))?, BRIDGE_TRANSITION_ELF)?.run()?;
    let journal = session.journal.as_ref().context("guest did not commit a journal")?.bytes.clone();
    let prover = get_prover_server(&ProverOpts::succinct())?;
    let mut segments = Vec::new();
    for (k, s) in session.segments.iter().enumerate() {
        segments.push(prover.prove_segment(&ctx, &s.resolve()?)?);
        eprintln!("segment {}/{} proven at {:.0} s", k + 1, session.segments.len(), t.elapsed().as_secs_f64());
    }
    let output = MaybePruned::Value(Some(Output {
        journal: MaybePruned::Pruned(journal.digest()),
        assumptions: Vec::<Assumption>::new().into(),
    }));
    let last = segments.last_mut().context("session is empty")?;
    ensure!(last.claim.output.digest() == output.digest(), "final segment output differs from the session output");
    last.claim.output = output;
    let segment_s = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let mut succinct = recursion::lift(&segments[0])?;
    for s in &segments[1..] {
        succinct = recursion::join(&succinct, &recursion::lift(s)?)?;
    }
    let lift_join_s = t.elapsed().as_secs_f64();
    let stats = serde_json::json!({
        "hal": prover_hal(),
        "image_id": image_id(),
        "cycles_user": session.user_cycles,
        "cycles_total": session.total_cycles,
        "segments": session.segments.len(),
        "segment_proving_seconds": segment_s,
        "lift_join_seconds": lift_join_s,
    });
    let fri = params_path.map(read_params).transpose()?;
    write_padded(out, &succinct, &journal, BRIDGE_TRANSITION_ID.into(), fri, stats)
}

/// The settlements' succinct receipts (stock), then the aggregation over their claims with them as assumptions.
fn agg_prove(out: &Path, params_path: Option<&Path>, inputs: &[String]) -> Result<()> {
    fs::create_dir_all(out)?;
    let fri = params_path.map(read_params).transpose()?;
    let prover = get_prover_server(&ProverOpts::succinct())?;
    let (mut claims, mut receipts, mut each) = (Vec::new(), Vec::new(), Vec::new());
    for p in inputs {
        let input = fs::read(p)?;
        let t = Instant::now();
        let info = prover.prove(env(&input, &hints(&input))?, BRIDGE_TRANSITION_ELF)?;
        each.push(serde_json::json!({"input": p, "cycles_user": info.stats.user_cycles,
                                     "segments": info.stats.segments, "seconds": t.elapsed().as_secs_f64()}));
        eprintln!("settlement {p} proven at {:.0} s", t.elapsed().as_secs_f64());
        claims.extend_from_slice(Digest::from(BRIDGE_TRANSITION_ID).as_bytes());
        claims.extend_from_slice(&info.receipt.journal.bytes);
        receipts.push(AssumptionReceipt::from(info.receipt));
    }
    let t = Instant::now();
    let info = prover.prove(agg_env(&claims, receipts)?, AGGREGATE_ELF)?;
    let stats = serde_json::json!({
        "hal": prover_hal(),
        "image_id": hex::encode(Digest::from(AGGREGATE_ID)),
        "settlements": each,
        "cycles_user": info.stats.user_cycles,
        "cycles_total": info.stats.total_cycles,
        "segments": info.stats.segments,
        "aggregate_succinct_seconds": t.elapsed().as_secs_f64(),
    });
    write_padded(out, info.receipt.inner.succinct()?, &info.receipt.journal.bytes, AGGREGATE_ID.into(), fri, stats)
}

/// Re-proves a succinct receipt under the `sha-256-padded` suite (with `fri`: under those parameters and hash suite;
/// the receipt must then fail native verification under stock parameters), verifies it natively, writes the files.
fn write_padded(
    out: &Path,
    succinct: &SuccinctReceipt<ReceiptClaim>,
    journal: &[u8],
    image: Digest,
    fri: Option<(String, FriParams)>,
    mut stats: serde_json::Value,
) -> Result<()> {
    let t = Instant::now();
    let (receipt, params) = match &fri {
        Some((hashfn, p)) => recursion::identity_sha256_padded_with(succinct, hashfn, *p)?,
        None => recursion::identity_sha256_padded(succinct)?,
    };
    stats["identity_sha256_padded_seconds"] = t.elapsed().as_secs_f64().into();
    match &fri {
        Some((_, p)) => {
            {
                let _g = fri_params::scoped(*p);
                verify(&receipt, &params, journal, image).context("native verification under the proof's parameters")?;
            }
            ensure!(*p == fri_params::STOCK || verify(&receipt, &params, journal, image).is_err(),
                    "the receipt also verifies under the stock parameters");
        }
        None => verify(&receipt, &params, journal, image).context("native verification of the padded receipt")?,
    }
    stats["seal_words"] = receipt.seal.len().into();
    stats["hashfn"] = receipt.hashfn.clone().into();
    stats["fri_params"] = fri.as_ref().map(|(_, p)| serde_json::json!({"queries": p.queries, "log_inv_rate": p.log_inv_rate,
        "fri_fold_po2": p.fri_fold_po2, "fri_min_degree": p.fri_min_degree, "pow_bits": p.pow_bits, "cap_log": p.cap_log}))
        .into();
    println!("{stats}");
    fs::write(out.join("stats.json"), serde_json::to_string_pretty(&stats)?)?;
    fs::write(out.join("journal.bin"), journal)?;
    fs::write(out.join("seal.bin"), bytemuck::cast_slice::<u32, u8>(&receipt.seal))?;
    fs::write(out.join("receipt.json"), serde_json::to_string_pretty(&receipt_json(&receipt, &params, journal)?)?)?;
    println!("padded receipt verified natively; claim {}", receipt.claim.digest());
    Ok(())
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("id") => println!("{}", image_id()),
        Some("exec") if a.len() == 3 => {
            let input = fs::read(&a[2])?;
            println!("{}", exec(&input, &hints(&input))?)
        }
        Some("exec") if a.len() == 4 => println!("{}", exec(&fs::read(&a[2])?, &fs::read(&a[3])?)?),
        Some("hints") if a.len() == 3 => println!("{}", hex::encode(hints(&fs::read(&a[2])?))),
        Some("prove") if a.len() == 4 => prove(&fs::read(&a[2])?, Path::new(&a[3]), None)?,
        Some("prove") if a.len() == 5 => prove(&fs::read(&a[2])?, Path::new(&a[3]), Some(Path::new(&a[4])))?,
        Some("agg-id") => println!("{}", hex::encode(Digest::from(AGGREGATE_ID))),
        Some("agg-exec") if a.len() == 3 => println!("{}", agg_exec(&fs::read(&a[2])?)?),
        Some("agg-prove") if a.len() >= 5 => {
            let params = (a[3] != "stock").then(|| Path::new(&a[3]));
            agg_prove(Path::new(&a[2]), params, &a[4..])?
        }
        _ => bail!(
            "usage: bridge-host id | exec <input.bin> [hints.bin] | hints <input.bin> | prove <input.bin> <out-dir> \
             [params.json] | agg-id | agg-exec <claims.bin> | agg-prove <out-dir> <params.json|stock> <input.bin>..."
        ),
    }
    Ok(())
}
