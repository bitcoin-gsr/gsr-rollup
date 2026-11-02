//! gsr-bridge/v1 side-system transition: a line-by-line port of `bridge/ledger.py::run_program`.
//!
//! Shared by the RISC Zero guest (`methods/guest`) and native tests. The input carries only the part of the account
//! tree the batch touches (Q12): those leaves, the siblings that connect them to the root, and the index the operator
//! chose for every credit (`AccountTree::from_witness`, `credit`). Cycles therefore grow with the batch, not with the
//! number of accounts. Rejections are `BatchRejected`s.
use std::collections::BTreeMap;

use k256::elliptic_curve::{
    group::Group,
    ops::{LinearCombination, Reduce},
    point::{AffineCoordinates, DecompactPoint},
    sec1::{FromEncodedPoint, ToEncodedPoint},
    PrimeField,
};
use k256::{AffinePoint, EncodedPoint, FieldBytes, ProjectivePoint, Scalar, U256};
use sha2::{Digest, Sha256};

pub const DUST: u64 = 330;
pub const DEP_LEN: usize = 100;
pub const REQ_LEN: usize = 211;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchRejected(pub &'static str);

type R<T> = Result<T, BatchRejected>;

fn ensure(c: bool, why: &'static str) -> R<()> {
    if c {
        Ok(())
    } else {
        Err(BatchRejected(why))
    }
}

pub fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn tagged(tag: &[u8], data: &[&[u8]]) -> [u8; 32] {
    let t = sha(&[tag]);
    let mut parts: Vec<&[u8]> = vec![&t, &t];
    parts.extend_from_slice(data);
    sha(&parts)
}

// ---------------------------------------------------------------------------------------------
// secp256k1 (test_framework.key semantics)

/// `verify_schnorr` of Bitcoin Core's test framework (BIP 340). Written out instead of k256's
/// `schnorr::Signature`, which also rejects r = 0 and s = 0 where BIP 340 does not.
pub fn verify_schnorr(pk: &[u8; 32], sig: &[u8; 64], msg: &[u8; 32]) -> bool {
    let Some(p) = Option::<AffinePoint>::from(AffinePoint::decompact(FieldBytes::from_slice(pk))) else {
        return false;
    };
    // r >= field size can never equal a canonical x coordinate, so the comparison below rejects it.
    let Some(s) = Option::<Scalar>::from(Scalar::from_repr(*FieldBytes::from_slice(&sig[32..]))) else {
        return false;
    };
    let e = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(tagged(b"BIP0340/challenge", &[&sig[..32], pk, msg])));
    let r = ProjectivePoint::lincomb(&ProjectivePoint::GENERATOR, &s, &ProjectivePoint::from(p), &-e);
    if bool::from(r.is_identity()) {
        return false;
    }
    let r = r.to_affine();
    !bool::from(r.y_is_odd()) && r.x().as_slice() == &sig[..32]
}

/// lift_x of BIP 340: the point with x coordinate x and an even y; None if x ≥ p or x is not on the curve.
fn lift_x(x: &[u8]) -> Option<AffinePoint> {
    AffinePoint::decompact(FieldBytes::from_slice(x)).into()
}

/// Where the batch check gets its lift_x points: each signature's R, and each key's P at its first use, in that
/// order. Natively (`Sqrt`) it takes the square root and records y. The guest (`Hint`) takes the recorded y from
/// the host and checks y < p, y even and y² = x³ + 7, a few multiplications instead of a square root (28.9k
/// cycles). x has exactly one such y, so the point is lift_x(x); a wrong or missing hint makes the batch check
/// fail, never pass.
pub enum Lift<'a> {
    Sqrt(Vec<[u8; 32]>),
    Hint(std::slice::Iter<'a, [u8; 32]>),
}

impl Lift<'_> {
    fn lift(&mut self, x: &[u8]) -> Option<AffinePoint> {
        match self {
            Lift::Sqrt(ys) => {
                let p = lift_x(x)?;
                ys.push(p.to_encoded_point(false).y()?.as_slice().try_into().ok()?);
                Some(p)
            }
            Lift::Hint(ys) => {
                let y = ys.next().filter(|y| y[31] & 1 == 0)?;
                let pt = EncodedPoint::from_affine_coordinates(FieldBytes::from_slice(x), FieldBytes::from_slice(y), false);
                AffinePoint::from_encoded_point(&pt).into()
            }
        }
    }
}

/// BIP 340 batch verification, all or nothing. With a_1 = 1 and a_i (i > 1) 128-bit integers derived from a hash
/// of every (pk, msg, sig), it checks (Σ a_i s_i)·G − Σ a_i·R_i − Σ (a_i e_i)·P_i = 0 with one multi-scalar
/// multiplication, instead of s·G − e·P per signature (two separate scalar multiplications in the zkVM). The
/// a_i depend on all inputs, so a batch with an invalid signature passes with probability about 2^-127 for
/// each set of inputs a prover tries. If every signature passes verify_schnorr, the batch passes.
pub fn verify_schnorr_batch(items: &[([u8; 32], [u8; 32], [u8; 64])], lift: &mut Lift) -> bool {
    if items.is_empty() {
        return true;
    }
    let mut h = Sha256::new();
    h.update(sha(&[b"gsr-bridge/v1/batch-verify"]));
    for (pk, msg, sig) in items {
        h.update(pk);
        h.update(msg);
        h.update(sig);
    }
    let seed: [u8; 32] = h.finalize().into();
    let mut terms: Vec<(AffinePoint, Scalar)> = Vec::with_capacity(2 * items.len() + 1);
    let mut key_term: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let mut s_sum = Scalar::ZERO;
    for (i, (pk, msg, sig)) in items.iter().enumerate() {
        let Some(r) = lift.lift(&sig[..32]) else {
            return false;
        };
        let Some(s) = Option::<Scalar>::from(Scalar::from_repr(*FieldBytes::from_slice(&sig[32..]))) else {
            return false;
        };
        let e = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(tagged(b"BIP0340/challenge", &[&sig[..32], pk, msg])));
        let a = if i == 0 {
            Scalar::ONE
        } else {
            let mut b = [0u8; 32];
            b[16..].copy_from_slice(&sha(&[&seed, &u32b(i as u32)])[..16]);
            b[31] |= 1; // never zero
            Scalar::from_repr(b.into()).unwrap()
        };
        s_sum += a * s;
        terms.push((-r, a));
        match key_term.get(pk) {
            Some(&j) => terms[j].1 += a * e, // one term per key: a sender's transfers share it
            None => {
                let Some(p) = lift.lift(pk) else {
                    return false;
                };
                key_term.insert(*pk, terms.len());
                terms.push((-p, a * e));
            }
        }
    }
    terms.push((AffinePoint::GENERATOR, s_sum));
    msm(&terms).is_identity()
}

/// Σ k_i·P_i by Pippenger's bucket method: per c-bit window, each point is added once to the bucket of its digit,
/// and the buckets are summed with a running sum; the windows share one chain of doublings.
fn msm(terms: &[(AffinePoint, Scalar)]) -> ec::Pt {
    let n = terms.len();
    let c = (1..=16).min_by_key(|&c| (256 + c - 1) / c * (n + (2 << c))).unwrap();
    let windows = (256 + c - 1) / c;
    let pts: Vec<ec::Pt> = terms.iter().map(|(p, _)| ec::Pt::from(p)).collect();
    // the scalars' c-bit digits, window-major: digits[w * n + i]
    let mut digits = vec![0u16; windows * n];
    for (i, (_, k)) in terms.iter().enumerate() {
        let be: [u8; 32] = k.to_bytes().into();
        let limb = |j: usize| if j < 4 { u64::from_be_bytes(be[24 - 8 * j..32 - 8 * j].try_into().unwrap()) } else { 0 };
        for w in 0..windows {
            let (j, o) = (w * c / 64, w * c % 64);
            let v = if o + c > 64 { limb(j) >> o | limb(j + 1) << (64 - o) } else { limb(j) >> o };
            digits[w * n + i] = (v & ((1 << c) - 1)) as u16;
        }
    }
    let mut acc = ec::Pt::ID;
    let mut buckets = vec![ec::Pt::ID; (1 << c) - 1];
    for w in (0..windows).rev() {
        for _ in 0..c {
            acc.dbl();
        }
        buckets.fill(ec::Pt::ID);
        for (p, &d) in pts.iter().zip(&digits[w * n..(w + 1) * n]) {
            if d != 0 {
                buckets[d as usize - 1].add(p);
            }
        }
        let (mut run, mut sum) = (ec::Pt::ID, ec::Pt::ID);
        for b in buckets.iter().rev() {
            run.add(b);
            sum.add(&run);
        }
        acc.add(&sum);
    }
    acc
}

/// Points for the MSM: RISC Zero's accelerated affine secp256k1 arithmetic in the guest, k256 natively. The
/// difftest checks that both give the same results.
#[cfg(all(target_os = "zkvm", target_arch = "riscv32"))]
mod ec {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    use risc0_bigint2::ec::{AffinePoint as B, Secp256k1Curve};

    #[derive(Clone, Copy)]
    pub struct Pt(B<8, Secp256k1Curve>);

    impl Pt {
        pub const ID: Pt = Pt(B::IDENTITY);

        pub fn from(p: &k256::AffinePoint) -> Pt {
            let e = p.to_encoded_point(false);
            let (Some(x), Some(y)) = (e.x(), e.y()) else {
                return Pt::ID;
            };
            // little-endian u32 words of the big-endian coordinates
            let words = |be: &[u8]| -> [u32; 8] {
                core::array::from_fn(|i| u32::from_le_bytes([be[31 - 4 * i], be[30 - 4 * i], be[29 - 4 * i], be[28 - 4 * i]]))
            };
            Pt(B::new_unchecked(words(x), words(y)))
        }

        // In place: a point is 68 bytes, and copying results out cost a third of the MSM's cycles.
        pub fn add(&mut self, o: &Pt) {
            let a = self.0;
            a.add(&o.0, &mut self.0);
        }

        pub fn dbl(&mut self) {
            let a = self.0;
            a.double(&mut self.0);
        }

        pub fn is_identity(&self) -> bool {
            self.0.is_identity()
        }
    }
}

#[cfg(not(all(target_os = "zkvm", target_arch = "riscv32")))]
mod ec {
    use k256::elliptic_curve::group::Group;
    use k256::ProjectivePoint;

    #[derive(Clone, Copy)]
    pub struct Pt(ProjectivePoint);

    impl Pt {
        pub const ID: Pt = Pt(ProjectivePoint::IDENTITY);

        pub fn from(p: &k256::AffinePoint) -> Pt {
            Pt(ProjectivePoint::from(*p))
        }

        pub fn add(&mut self, o: &Pt) {
            self.0 += o.0;
        }

        pub fn dbl(&mut self) {
            self.0 = self.0.double();
        }

        pub fn is_identity(&self) -> bool {
            bool::from(self.0.is_identity())
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Account sum tree (SPEC §7.1)

fn u32b(n: u32) -> [u8; 4] {
    n.to_le_bytes()
}

fn u64b(n: u64) -> [u8; 8] {
    n.to_le_bytes()
}

/// Unsigned LEB128: 7 bits per byte, low group first, high bit set on every byte but the last.
fn varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

pub fn leaf_hash(pk: &[u8; 32], bal: u64, nonce: u32) -> [u8; 32] {
    sha(&[&[0], pk, &u64b(bal), &u32b(nonce)])
}

pub fn node_hash(l: &[u8; 32], r: &[u8; 32], sl: u64, sr: u64) -> [u8; 32] {
    sha(&[&[1], l, r, &u64b(sl), &u64b(sr)])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leaf {
    pub pk: [u8; 32],
    pub bal: u64,
    pub nonce: u32,
}

type Node = ([u8; 32], u64);

pub const EMPTY: Leaf = Leaf { pk: [0; 32], bal: 0, nonce: 0 };

/// The part of the account tree a batch touches: its leaves, and the sibling nodes that connect them to the root.
#[derive(Clone)]
pub struct AccountTree {
    d: u32,
    empty: Vec<Node>,
    /// The witness nodes off the touched paths, per level, ascending by position.
    sibs: Vec<Vec<(u64, Node)>>,
    /// The touched leaves; an empty slot is `EMPTY`. Any other index is not in the input.
    pub leaves: BTreeMap<u32, Leaf>,
}

impl AccountTree {
    pub fn new(d: u32) -> R<Self> {
        ensure(d <= 32, "depth")?;
        let mut empty = vec![(leaf_hash(&[0; 32], 0, 0), 0)];
        for _ in 0..d {
            let (h, _) = *empty.last().unwrap();
            empty.push((node_hash(&h, &h, 0, 0), 0));
        }
        Ok(AccountTree { d, empty, sibs: vec![Vec::new(); d as usize + 1], leaves: BTreeMap::new() })
    }

    /// The tree before the batch, from a witness (Q12): the touched leaves with their values (`EMPTY` for a slot a new
    /// account will take) and the siblings off their paths; a sibling that is not given is empty. `root` computes
    /// every touched path from the leaves, so a node given on a touched path is ignored, and the root is a function of
    /// the touched leaves and the off-path siblings alone. A batch that touches no leaf gives the root itself (level
    /// D). The settle leaf checks that root against the head (`old_root` in T), so a witness that omits or alters a
    /// non-empty node fails there. Indices are < 2^D and strictly ascending, so each touched leaf has one value.
    pub fn from_witness(d: u32, leaves: &[(u32, Leaf)], sibs: &[(u8, u32, Node)]) -> R<Self> {
        let mut t = AccountTree::new(d)?;
        let mut last = None;
        for (lvl, pos, node) in sibs {
            ensure(last.map_or(true, |p| (*lvl, *pos) > p), "siblings not ascending")?;
            ensure((*lvl as u32) <= d && (*pos as u64) < (1u64 << (d - *lvl as u32)), "sibling out of range")?;
            t.sibs[*lvl as usize].push((*pos as u64, *node));
            last = Some((*lvl, *pos));
        }
        let mut last: Option<u32> = None;
        for (i, l) in leaves {
            ensure(last.map_or(true, |p| *i > p), "leaf indices not ascending")?;
            t.set(*i, l.pk, l.bal, l.nonce)?;
            last = Some(*i);
        }
        Ok(t)
    }

    fn sib(&self, lvl: usize, pos: u64) -> Node {
        let v = &self.sibs[lvl];
        v.binary_search_by_key(&pos, |(p, _)| *p).map_or(self.empty[lvl], |k| v[k].1)
    }

    pub fn set(&mut self, idx: u32, pk: [u8; 32], bal: u64, nonce: u32) -> R<()> {
        ensure((idx as u64) < (1u64 << self.d), "leaf index beyond depth")?;
        self.leaves.insert(idx, Leaf { pk, bal, nonce });
        Ok(())
    }

    /// The root over the touched leaves and the witness siblings, level by level: a node whose two children are both
    /// on touched paths combines them, otherwise the other child comes from the witness or is empty. Each node is
    /// hashed once per call, so paths that share upper levels are not recomputed leaf by leaf.
    pub fn root(&self) -> R<Node> {
        let mut cur: Vec<(u64, Node)> =
            self.leaves.iter().map(|(i, l)| (*i as u64, (leaf_hash(&l.pk, l.bal, l.nonce), l.bal))).collect();
        if cur.is_empty() {
            return Ok(self.sib(self.d as usize, 0));
        }
        for lvl in 0..self.d as usize {
            let mut next = Vec::with_capacity((cur.len() + 1) / 2);
            let mut k = 0;
            while k < cur.len() {
                let (pos, node) = cur[k];
                let (l, r) = if pos % 2 == 1 {
                    (self.sib(lvl, pos - 1), node)
                } else if k + 1 < cur.len() && cur[k + 1].0 == pos + 1 {
                    k += 1;
                    (node, cur[k].1)
                } else {
                    (node, self.sib(lvl, pos + 1))
                };
                let s = l.1.checked_add(r.1).ok_or(BatchRejected("sum overflow"))?;
                next.push((pos / 2, (node_hash(&l.0, &r.0, l.1, r.1), s)));
                k += 1;
            }
            cur = next;
        }
        Ok(cur[0].1)
    }

    fn leaf(&self, idx: u32) -> R<Leaf> {
        self.leaves.get(&idx).copied().ok_or(BatchRejected("account not in the witness"))
    }
}

/// Credit `pk` at the index the operator chose: its account, or an empty slot for a new one. The program no longer
/// sees the whole tree, so it cannot check that `pk` has no other account; a duplicate only splits the owner's
/// balance over two leaves (exits sign `bal ‖ nonce`, review 2b I-1).
fn credit(t: &mut AccountTree, idx: u32, pk: [u8; 32], amount: u64) -> R<()> {
    let l = t.leaf(idx)?;
    if l == EMPTY {
        t.set(idx, pk, amount, 0)
    } else {
        ensure(l.pk == pk, "credit to another key")?;
        t.set(idx, l.pk, l.bal.checked_add(amount).ok_or(BatchRejected("balance overflow"))?, l.nonce)
    }
}

/// Dust floor (review 2b M-1): a debit leaving 0 < rest < DUST takes the whole balance.
fn sweep(bal: u64, amount: u64) -> u64 {
    let rest = bal - amount;
    if 0 < rest && rest < DUST {
        bal
    } else {
        amount
    }
}

pub fn standard_dest(spk: &[u8]) -> bool {
    (spk.len() == 22 && spk[..2] == [0x00, 0x14]) || (spk.len() == 34 && (spk[..2] == [0x00, 0x20] || spk[..2] == [0x51, 0x20]))
}

// ---------------------------------------------------------------------------------------------
// L2 messages

pub fn transfer_msg(bid: &[u8; 32], frm: u32, to_pk: &[u8; 32], amount: u64, nonce: u32) -> [u8; 32] {
    sha(&[b"gsr-bridge/v1/transfer", bid, &u32b(frm), to_pk, &u64b(amount), &u32b(nonce)])
}

pub fn withdraw_msg(bid: &[u8; 32], frm: u32, amount: u64, dest: &[u8], nonce: u32) -> R<[u8; 32]> {
    ensure(dest.len() <= 255, "destination too long")?;
    Ok(sha(&[b"gsr-bridge/v1/withdraw", bid, &u32b(frm), &u64b(amount), &[dest.len() as u8], dest, &u32b(nonce)]))
}

// ---------------------------------------------------------------------------------------------
// Withdrawal payouts (SPEC §6)

/// The payout outputs as OP_TX COLLATE serializes them: (amount u64 ‖ spk_len u8 ‖ spk)*.
fn collate(outs: &[(u64, Vec<u8>)]) -> R<Vec<u8>> {
    let mut b = Vec::new();
    for (a, spk) in outs {
        ensure(spk.len() < 0xfd, "long scriptPubKey")?;
        b.extend_from_slice(&u64b(*a));
        b.push(spk.len() as u8);
        b.extend_from_slice(spk);
    }
    Ok(b)
}

// ---------------------------------------------------------------------------------------------
// Program

pub struct Deposit {
    pub outpoint: [u8; 36],
    pub amount: u64,
    pub dep: Vec<u8>,
    /// where the recipient is credited
    pub to: u32,
}

pub struct Request {
    pub outpoint: [u8; 36],
    pub bond: u64,
    pub req: Vec<u8>,
}

pub struct Transfer {
    pub frm: u32,
    pub to_pk: [u8; 32],
    pub amount: u64,
    pub nonce: u32,
    pub sig: [u8; 64],
    /// where `to_pk` is credited
    pub to: u32,
}

pub struct Withdrawal {
    pub frm: u32,
    pub amount: u64,
    pub dest: Vec<u8>,
    pub nonce: u32,
    pub sig: [u8; 64],
}

/// One bridge's batch: `run_program(bid, tree, old_value, seq, batch)`.
pub struct BridgeBatch {
    pub bid: [u8; 32],
    pub depth: u32,
    pub old_value: u64,
    pub seq: u32,
    /// the witness of the old tree (`AccountTree::from_witness`)
    pub leaves: Vec<(u32, Leaf)>,
    pub sibs: Vec<(u8, u32, Node)>,
    pub deposits: Vec<Deposit>,
    pub transfers: Vec<Transfer>,
    pub withdrawals: Vec<Withdrawal>,
    pub requests: Vec<Request>,
    pub beneficiary: [u8; 32],
    /// where the beneficiary is credited with the request bonds
    pub benef_to: u32,
}

pub struct Transition {
    pub t_rest: Vec<u8>,
    pub th: [u8; 32],
    /// pi = H(bridge_id ‖ th), the journal (SPEC §4.6, §5)
    pub pi: [u8; 32],
    pub honoured: Vec<bool>,
    /// The DA blob (SPEC §8): the changed leaves, diff-encoded. Its hash is in t_rest.
    pub da: Vec<u8>,
    /// S's outputs 1..k, collated; wd_hash = H(payouts), or 32 zero bytes when there are none.
    pub payouts: Vec<u8>,
}

pub fn run_program(b: &BridgeBatch) -> R<Transition> {
    run_program_with(b, &mut Lift::Sqrt(Vec::new()))
}

pub fn run_program_with(b: &BridgeBatch, lift: &mut Lift) -> R<Transition> {
    let bid = &b.bid;
    let mut t = AccountTree::from_witness(b.depth, &b.leaves, &b.sibs)?;
    let (old_root, old_sum) = t.root()?;
    ensure(old_sum == b.old_value, "old value mismatch")?;
    let before = t.leaves.clone();
    let mut wds: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut dep_recs = Vec::new();
    let mut dsum: u64 = 0;
    // transfer and withdrawal signatures, checked together after the loops (a bad one rejects the batch either way)
    let mut sigs: Vec<(&'static str, [u8; 32], [u8; 32], [u8; 64])> = Vec::new();
    for d in &b.deposits {
        ensure(d.dep.len() == DEP_LEN, "deposit length")?;
        ensure(&d.dep[0..32] == bid, "deposit for another bridge")?;
        credit(&mut t, d.to, d.dep[32..64].try_into().unwrap(), d.amount)?;
        dep_recs.extend_from_slice(&d.outpoint);
        dep_recs.extend_from_slice(&u64b(d.amount));
        dep_recs.extend_from_slice(&d.dep);
        dsum = dsum.checked_add(d.amount).ok_or(BatchRejected("deposit overflow"))?;
    }
    for x in &b.transfers {
        let l = t.leaf(x.frm)?;
        ensure(x.nonce == l.nonce && l.bal >= x.amount, "bad transfer")?;
        sigs.push(("bad transfer", l.pk, transfer_msg(bid, x.frm, &x.to_pk, x.amount, x.nonce), x.sig));
        t.set(x.frm, l.pk, l.bal - x.amount, l.nonce.checked_add(1).ok_or(BatchRejected("nonce overflow"))?)?;
        credit(&mut t, x.to, x.to_pk, x.amount)?;
    }
    for w in &b.withdrawals {
        let l = t.leaf(w.frm)?;
        ensure(w.nonce == l.nonce && l.bal >= w.amount, "bad withdrawal")?;
        sigs.push(("bad withdrawal", l.pk, withdraw_msg(bid, w.frm, w.amount, &w.dest, w.nonce)?, w.sig));
        ensure(w.amount >= DUST && standard_dest(&w.dest), "non-standard withdrawal")?;
        let amount = sweep(l.bal, w.amount);
        t.set(w.frm, l.pk, l.bal - amount, l.nonce.checked_add(1).ok_or(BatchRejected("nonce overflow"))?)?;
        wds.push((amount, w.dest.clone()));
    }
    if !verify_schnorr_batch(&sigs.iter().map(|(_, pk, m, s)| (*pk, *m, *s)).collect::<Vec<_>>(), lift) {
        // name the first bad signature, as when each was checked in place
        return Err(BatchRejected(sigs.iter().find(|(_, pk, m, s)| !verify_schnorr(pk, s, m)).map_or("bad signature", |x| x.0)));
    }
    let mut req_recs = Vec::new();
    let mut rsum: u64 = 0;
    let mut honoured = Vec::new();
    for q in &b.requests {
        let r = &q.req;
        ensure(r.len() == REQ_LEN, "request length")?;
        // r[32..64] is the bridge's refund_h: where the bond goes back if nobody settles the request
        let pk: [u8; 32] = r[64..96].try_into().unwrap();
        let amount = u64::from_le_bytes(r[96..104].try_into().unwrap());
        let nonce = u32::from_le_bytes(r[104..108].try_into().unwrap());
        let dl = r[108] as usize;
        let dest = &r[109..109 + dl.min(98)]; // dl > 34 is refused below anyway
        let sig: [u8; 64] = r[143..207].try_into().unwrap();
        let idx = u32::from_le_bytes(r[207..211].try_into().unwrap());
        let mut ok = &r[0..32] == bid
            && dl <= 34
            && standard_dest(dest)
            && amount >= DUST
            && verify_schnorr(&pk, &sig, &sha(&[b"gsr-bridge/v1/request", &r[..143]]));
        // The request names its account, so a rejection is provable from that leaf alone (an out-of-range index
        // needs none); the operator must put the leaf in the witness to settle the request at all.
        let mut target = None;
        if ok && (idx as u64) < (1u64 << b.depth) {
            let l = t.leaf(idx)?;
            ok = l.pk == pk && nonce == l.nonce && l.bal >= amount;
            target = Some((idx, l));
        } else {
            ok = false;
        }
        if ok {
            let (i, l) = target.unwrap();
            let amount = sweep(l.bal, amount);
            t.set(i, l.pk, l.bal - amount, l.nonce.checked_add(1).ok_or(BatchRejected("nonce overflow"))?)?;
            wds.push((amount, dest.to_vec()));
        }
        honoured.push(ok);
        req_recs.extend_from_slice(&q.outpoint);
        req_recs.extend_from_slice(&u64b(q.bond));
        req_recs.extend_from_slice(r);
        rsum = rsum.checked_add(q.bond).ok_or(BatchRejected("bond overflow"))?;
    }
    if rsum != 0 {
        credit(&mut t, b.benef_to, b.beneficiary, rsum)?;
    }
    let wd_total = wds.iter().try_fold(0u64, |s, (a, _)| s.checked_add(*a)).ok_or(BatchRejected("withdrawal overflow"))?;
    let payouts = collate(&wds)?;
    let wd_hash = if wds.is_empty() { [0; 32] } else { sha(&[&payouts]) };
    let new_value = (b.old_value as i128) + (dsum as i128) + (rsum as i128) - (wd_total as i128);
    ensure((0..=u64::MAX as i128).contains(&new_value), "value out of range")?;
    let new_value = new_value as u64;
    let (new_root, new_sum) = t.root()?;
    ensure(new_sum == new_value, "value mismatch")?;
    let changed: Vec<u32> = t.leaves.iter().filter(|(i, l)| before.get(i) != Some(l)).map(|(i, _)| *i).collect();
    ensure(!changed.iter().any(|i| (1..DUST).contains(&t.leaves[i].bal)), "dust balance")?;
    // DA (SPEC §8, Q5): each changed leaf as a change against its value before the batch. A key is written only for a
    // slot that was empty: credit never changes the key of a taken slot, and nonces only grow.
    let mut da = Vec::new();
    varint(&mut da, changed.len() as u64);
    let mut prev = 0;
    for i in &changed {
        let (l, b) = (&t.leaves[i], &before[i]);
        let new = *b == EMPTY;
        varint(&mut da, (i - prev) as u64);
        varint(&mut da, ((l.nonce - b.nonce) as u64) << 1 | new as u64);
        if new {
            da.extend_from_slice(&l.pk);
        }
        varint(&mut da, l.bal);
        prev = *i;
    }
    let mut t_rest = Vec::with_capacity(32 * 7 + 28);
    for p in [
        &old_root[..],
        &new_root,
        &u64b(b.old_value),
        &u64b(new_value),
        &u32b(b.seq),
        &sha(&[&dep_recs]),
        &sha(&[&req_recs]),
        &wd_hash,
        &u64b(wd_total),
        &sha(&[&da]),
        &b.beneficiary,
    ] {
        t_rest.extend_from_slice(p);
    }
    let th = sha(&[&t_rest]);
    Ok(Transition { pi: sha(&[bid, &th]), th, t_rest, honoured, da, payouts })
}

// ---------------------------------------------------------------------------------------------
// Input encoding (written by `bridge/accounts.py::encode`), all integers little-endian:
//   bid[32] u8 D u64 old_value u32 seq
//   u32 n, n × (u32 idx, pk[32], u64 bal, u32 nonce)            touched leaves (zeros: an empty slot), ascending idx
//   u32 n, n × (u8 lvl, u32 pos, hash[32], u64 sum)              siblings off the touched paths, ascending (lvl, pos)
//   u32 n, n × (outpoint[36], u64 amount, u32 len, dep[len], u32 to)     deposits
//   u32 n, n × (u32 frm, to_pk[32], u64 amount, u32 nonce, sig[64], u32 to)
//   u32 n, n × (u32 frm, u64 amount, u32 len, dest[len], u32 nonce, sig[64])
//   u32 n, n × (outpoint[36], u64 bond, u32 len, req[len])       requests
//   beneficiary[32] u32 benef_to
// and nothing after it.

struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> R<&'a [u8]> {
        ensure(self.0.len() >= n, "truncated input")?;
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn arr<const N: usize>(&mut self) -> R<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn u8(&mut self) -> R<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> R<u32> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    fn u64(&mut self) -> R<u64> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
    fn bytes(&mut self) -> R<Vec<u8>> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }
    fn list<T>(&mut self, f: impl Fn(&mut Self) -> R<T>) -> R<Vec<T>> {
        let n = self.u32()?;
        (0..n).map(|_| f(self)).collect()
    }
}

pub fn parse(input: &[u8]) -> R<BridgeBatch> {
    let c = &mut Cur(input);
    let batch = BridgeBatch {
        bid: c.arr()?,
        depth: c.u8()? as u32,
        old_value: c.u64()?,
        seq: c.u32()?,
        leaves: c.list(|c| Ok((c.u32()?, Leaf { pk: c.arr()?, bal: c.u64()?, nonce: c.u32()? })))?,
        sibs: c.list(|c| Ok((c.u8()?, c.u32()?, (c.arr()?, c.u64()?))))?,
        deposits: c.list(|c| Ok(Deposit { outpoint: c.arr()?, amount: c.u64()?, dep: c.bytes()?, to: c.u32()? }))?,
        transfers: c.list(|c| {
            Ok(Transfer { frm: c.u32()?, to_pk: c.arr()?, amount: c.u64()?, nonce: c.u32()?, sig: c.arr()?, to: c.u32()? })
        })?,
        withdrawals: c.list(|c| {
            Ok(Withdrawal { frm: c.u32()?, amount: c.u64()?, dest: c.bytes()?, nonce: c.u32()?, sig: c.arr()? })
        })?,
        requests: c.list(|c| Ok(Request { outpoint: c.arr()?, bond: c.u64()?, req: c.bytes()? }))?,
        beneficiary: c.arr()?,
        benef_to: c.u32()?,
    };
    ensure(c.0.is_empty(), "trailing input")?;
    Ok(batch)
}

/// The journal: pi. The settle leaf computes pi and hashes it, which gives exactly the journal digest inside RISC
/// Zero's ReceiptClaim, so the verifier derives the claim from it.
pub fn journal(input: &[u8], hints: &[[u8; 32]]) -> R<[u8; 32]> {
    Ok(run_program_with(&parse(input)?, &mut Lift::Hint(hints.iter()))?.pi)
}

/// The host's lift_x hints for `journal`: the y coordinates the native run computes, in the order the batch check
/// lifts them (fewer if the batch is rejected before the check ends).
pub fn hints(input: &[u8]) -> Vec<[u8; 32]> {
    let mut lift = Lift::Sqrt(Vec::new());
    let _ = parse(input).and_then(|b| run_program_with(&b, &mut lift));
    match lift {
        Lift::Sqrt(ys) => ys,
        Lift::Hint(_) => unreachable!(),
    }
}
