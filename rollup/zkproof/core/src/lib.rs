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
    sec1::ToEncodedPoint,
    PrimeField,
};
use k256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar, U256};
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

const SHA256_IV: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

fn compress(state: &mut [u32; 8], blocks: &[[u32; 16]]) {
    use sha2::digest::{generic_array::GenericArray, typenum::U64};
    // SAFETY: GenericArray<u8, U64> has the layout of [u8; 64]
    sha2::compress256(state, unsafe { core::slice::from_raw_parts(blocks.as_ptr() as *const GenericArray<u8, U64>, blocks.len()) });
}

/// SHA-256 of `prefix` bytes already compressed into `state` (a multiple of 64) followed by `len` bytes that `fill`
/// writes, through the compression function on a word-aligned buffer of B blocks, which must hold those bytes and the
/// padding. RISC Zero's accelerator copies unaligned blocks into a fresh vector, and the digest wrapper adds its own
/// buffering; the hashes of the tree and of the signature batch skip both.
fn sha_cont<const B: usize>(state: &[u32; 8], prefix: usize, len: usize, fill: impl FnOnce(&mut [u8])) -> [u8; 32] {
    let mut w = [[0u32; 16]; B];
    // SAFETY: B × 64 initialised bytes, u8 has no alignment requirement
    let buf = unsafe { core::slice::from_raw_parts_mut(w.as_mut_ptr() as *mut u8, 64 * B) };
    fill(&mut buf[..len]);
    buf[len] = 0x80;
    buf[64 * B - 8..].copy_from_slice(&(8 * (prefix + len) as u64).to_be_bytes());
    let mut state = *state;
    compress(&mut state, &w);
    let mut out = [0u8; 32];
    for (o, s) in out.chunks_exact_mut(4).zip(state) {
        o.copy_from_slice(&s.to_be_bytes());
    }
    out
}

fn sha_aligned<const B: usize>(len: usize, fill: impl FnOnce(&mut [u8])) -> [u8; 32] {
    sha_cont::<B>(&SHA256_IV, 0, len, fill)
}

/// The state after the 64-byte prefix tag_hash ‖ tag_hash of a BIP 340 tagged hash.
fn tag_midstate(tag: &[u8]) -> [u32; 8] {
    let t = sha(&[tag]);
    let mut w = [[0u32; 16]; 1];
    // SAFETY: 64 initialised bytes
    let buf = unsafe { core::slice::from_raw_parts_mut(w.as_mut_ptr() as *mut u8, 64) };
    buf[..32].copy_from_slice(&t);
    buf[32..].copy_from_slice(&t);
    let mut state = SHA256_IV;
    compress(&mut state, &w);
    state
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
/// the host and checks y < p, y even and y² = x³ + 7 (`ec::Pt::from_xy`), a few multiplications instead of a
/// square root (28.9k cycles). x has exactly one such y, so the point is lift_x(x); a wrong or missing hint makes
/// the batch check fail, never pass.
pub enum Lift<'a> {
    Sqrt(Vec<[u8; 32]>),
    Hint(std::slice::Iter<'a, [u8; 32]>),
}

impl Lift<'_> {
    fn lift(&mut self, x: &[u8; 32]) -> Option<ec::Pt> {
        match self {
            Lift::Sqrt(ys) => {
                let p = lift_x(x)?;
                ys.push(p.to_encoded_point(false).y()?.as_slice().try_into().ok()?);
                Some(ec::Pt::from(&p))
            }
            Lift::Hint(ys) => {
                let y = ys.next().filter(|y| y[31] & 1 == 0)?;
                ec::Pt::from_xy(x, y)
            }
        }
    }
}

/// BIP 340 batch verification, all or nothing. With a_1 = 1 and a_i (i > 1) 128-bit integers derived from a hash
/// of every (pk, msg, sig), it checks Σ a_i·R_i + Σ (a_i e_i)·P_i − (Σ a_i s_i)·G = 0 with one multi-scalar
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
    let challenge = tag_midstate(b"BIP0340/challenge");
    let mut terms: Vec<(ec::Pt, Scalar)> = Vec::with_capacity(2 * items.len() + 1);
    let mut key_term: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let mut s_sum = Scalar::ZERO;
    for (i, (pk, msg, sig)) in items.iter().enumerate() {
        let Some(r) = lift.lift(sig[..32].try_into().unwrap()) else {
            return false;
        };
        let Some(s) = Option::<Scalar>::from(Scalar::from_repr(*FieldBytes::from_slice(&sig[32..]))) else {
            return false;
        };
        let e = sha_cont::<2>(&challenge, 64, 96, |b| {
            b[..32].copy_from_slice(&sig[..32]);
            b[32..64].copy_from_slice(pk);
            b[64..].copy_from_slice(msg);
        });
        let e = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(e));
        let a = if i == 0 {
            Scalar::ONE
        } else {
            let mut b = [0u8; 32];
            let h = sha_aligned::<1>(36, |b| {
                b[..32].copy_from_slice(&seed);
                b[32..].copy_from_slice(&u32b(i as u32));
            });
            b[16..].copy_from_slice(&h[..16]);
            b[31] |= 1; // never zero
            Scalar::from_repr(b.into()).unwrap()
        };
        s_sum += a * s;
        terms.push((r, a));
        match key_term.get(pk) {
            Some(&j) => terms[j].1 += a * e, // one term per key: a sender's transfers share it
            None => {
                let Some(p) = lift.lift(pk) else {
                    return false;
                };
                key_term.insert(*pk, terms.len());
                terms.push((p, a * e));
            }
        }
    }
    // negate the one G scalar rather than every R and P
    terms.push((ec::Pt::from(&AffinePoint::GENERATOR), -s_sum));
    msm(&terms)
}

/// A point that is written alternately into two slots: an addition reads one and writes the other, so no 68-byte
/// point is copied (copies were a quarter of the guest's cycles).
#[derive(Clone, Copy)]
struct Acc([ec::Pt; 2], usize);

impl Acc {
    const ID: Acc = Acc([ec::Pt::ID; 2], 0);

    fn get(&self) -> &ec::Pt {
        &self.0[self.1]
    }

    fn add(&mut self, p: &ec::Pt) {
        let [a, b] = &mut self.0;
        if self.1 == 0 { a.add_into(p, b) } else { b.add_into(p, a) }
        self.1 ^= 1;
    }

    fn dbl(&mut self) {
        let [a, b] = &mut self.0;
        if self.1 == 0 { a.dbl_into(b) } else { b.dbl_into(a) }
        self.1 ^= 1;
    }
}

/// Whether Σ k_i·P_i = 0, by Pippenger's bucket method with signed digits: per c-bit window, each point (or its
/// negation, for a negative digit) is added once to the bucket of its digit's magnitude, and the 2^(c-1) buckets are
/// summed with a running sum; the windows share one chain of doublings. A bucket's first point is kept by reference,
/// so it is not copied either.
fn msm(terms: &[(ec::Pt, Scalar)]) -> bool {
    let n = terms.len();
    // the scalars as little-endian 64-bit limbs, and their bit lengths (the R terms' a_i have 128 bits)
    let limbs: Vec<[u64; 4]> = terms
        .iter()
        .map(|(_, k)| {
            let be: [u8; 32] = k.to_bytes().into();
            core::array::from_fn(|j| u64::from_be_bytes(be[24 - 8 * j..32 - 8 * j].try_into().unwrap()))
        })
        .collect();
    let bits: Vec<usize> = limbs.iter().map(|l| (0..4).rev().find(|&j| l[j] != 0).map_or(0, |j| 64 * j + 64 - l[j].leading_zeros() as usize)).collect();
    // window size: point additions into buckets (a digit per window up to one bit above the scalar, for the carry)
    // plus two per bucket and window to sum them
    let cost = |c: usize| bits.iter().map(|b| (b + c) / c).sum::<usize>() + (257 + c - 1) / c * (1 << c);
    let c = (2..=16).min_by_key(|&c| cost(c)).unwrap();
    let windows = (257 + c - 1) / c; // 257 bits: the last carry fits
    let half = 1i32 << (c - 1);
    // the terms by their number of windows, most first (a counting sort), so that the terms whose digit at window w
    // can be nonzero are the prefix active[w], and the upper windows skip the R terms
    let tops: Vec<usize> = bits.iter().map(|b| (b + c) / c).collect();
    let mut start = vec![0usize; windows + 2];
    for &t in &tops {
        start[t] += 1;
    }
    let active: Vec<usize> = (0..windows).map(|w| start[w + 1..].iter().sum()).collect();
    let mut next = 0;
    for t in (0..=windows).rev() {
        let k = start[t];
        start[t] = next;
        next += k;
    }
    let mut order = vec![0usize; n];
    for (i, &t) in tops.iter().enumerate() {
        order[start[t]] = i;
        start[t] += 1;
    }
    // signed digits in (-2^(c-1), 2^(c-1)], window-major: digits[w * n + i] for the i-th term in that order
    let mut digits = vec![0i16; windows * n];
    for (i, &o) in order.iter().enumerate() {
        let l = &limbs[o];
        let limb = |j: usize| if j < 4 { l[j] } else { 0 };
        let mut carry = 0;
        for w in 0..tops[o] {
            let (j, o) = (w * c / 64, w * c % 64);
            let v = if o + c > 64 { limb(j) >> o | limb(j + 1) << (64 - o) } else { limb(j) >> o };
            let mut d = (v & ((1 << c) - 1)) as i32 + carry;
            carry = (d > half) as i32;
            d -= carry << c;
            digits[w * n + i] = d as i16;
        }
    }
    // in the sorted order: pts[i] and pts[n + i] = -pts[i]
    let pts: Vec<ec::Pt> = order.iter().map(|&o| terms[o].0).chain(order.iter().map(|&o| terms[o].0.neg())).collect();
    const EMPTY: u32 = u32::MAX;
    const SUM: u32 = u32::MAX - 1;
    // per bucket: EMPTY, the index of its one point in pts, or SUM (its value is in `sums`)
    let mut tag = vec![EMPTY; half as usize];
    let mut sums = vec![Acc::ID; half as usize];
    let mut acc = Acc::ID;
    for w in (0..windows).rev() {
        if !acc.get().is_identity() {
            for _ in 0..c {
                acc.dbl();
            }
        }
        tag.fill(EMPTY);
        for (i, &d) in digits[w * n..w * n + active[w]].iter().enumerate() {
            if d == 0 {
                continue;
            }
            let (b, r) = ((d.unsigned_abs() - 1) as usize, if d > 0 { i } else { n + i });
            match tag[b] {
                EMPTY => tag[b] = r as u32,
                SUM => sums[b].add(&pts[r]),
                q => {
                    pts[q as usize].add_into(&pts[r], &mut sums[b].0[0]);
                    sums[b].1 = 0;
                    tag[b] = SUM;
                }
            }
        }
        let (mut run, mut sum) = (Acc::ID, Acc::ID);
        for b in (0..half as usize).rev() {
            match tag[b] {
                EMPTY => {}
                SUM => run.add(sums[b].get()),
                q => run.add(&pts[q as usize]),
            }
            if !run.get().is_identity() {
                sum.add(run.get());
            }
        }
        acc.add(sum.get());
    }
    acc.get().is_identity()
}

/// Points for the MSM: RISC Zero's accelerated affine secp256k1 arithmetic in the guest, k256 natively. The
/// difftest checks that both give the same results.
#[cfg(all(target_os = "zkvm", target_arch = "riscv32"))]
mod ec {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    use risc0_bigint2::ec::{AffinePoint as B, Secp256k1Curve};
    use risc0_bigint2::field::{modadd_256, modmul_256};

    /// secp256k1's p as little-endian u32 words
    const P: [u32; 8] = [0xFFFFFC2F, 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF];

    #[derive(Clone, Copy)]
    pub struct Pt(B<8, Secp256k1Curve>);

    /// little-endian u32 words of a big-endian coordinate
    fn words(be: &[u8]) -> [u32; 8] {
        core::array::from_fn(|i| u32::from_le_bytes([be[31 - 4 * i], be[30 - 4 * i], be[29 - 4 * i], be[28 - 4 * i]]))
    }

    // word loops: the slice comparisons went through memcmp
    fn less(a: &[u32; 8], b: &[u32; 8]) -> bool {
        for i in (0..8).rev() {
            if a[i] != b[i] {
                return a[i] < b[i];
            }
        }
        false
    }

    fn eq(a: &[u32; 8], b: &[u32; 8]) -> bool {
        (0..8).all(|i| a[i] == b[i])
    }

    impl Pt {
        pub const ID: Pt = Pt(B::IDENTITY);

        pub fn from(p: &k256::AffinePoint) -> Pt {
            let e = p.to_encoded_point(false);
            let (Some(x), Some(y)) = (e.x(), e.y()) else {
                return Pt::ID;
            };
            Pt(B::new_unchecked(words(x), words(y)))
        }

        /// (x, y) if x < p, y < p and y² = x³ + 7
        pub fn from_xy(x: &[u8; 32], y: &[u8; 32]) -> Option<Pt> {
            let (x, y) = (words(x), words(y));
            if !less(&x, &P) || !less(&y, &P) {
                return None;
            }
            let (mut y2, mut x2, mut x3, mut rhs) = ([0u32; 8], [0u32; 8], [0u32; 8], [0u32; 8]);
            modmul_256(&y, &y, &P, &mut y2);
            modmul_256(&x, &x, &P, &mut x2);
            modmul_256(&x2, &x, &P, &mut x3);
            modadd_256(&x3, &[7, 0, 0, 0, 0, 0, 0, 0], &P, &mut rhs);
            eq(&y2, &rhs).then(|| Pt(B::new_unchecked(x, y)))
        }

        /// (x, p - y); secp256k1 has no point with y = 0
        pub fn neg(&self) -> Pt {
            let Some([x, y]) = self.0.as_u32s() else {
                return Pt::ID;
            };
            let mut ny = [0u32; 8];
            let mut borrow = 0u64;
            for i in 0..8 {
                let d = P[i] as u64 - y[i] as u64 - borrow;
                ny[i] = d as u32;
                borrow = (d >> 63) & 1;
            }
            Pt(B::new_unchecked(*x, ny))
        }

        /// out = self + o (out must not alias either operand)
        pub fn add_into(&self, o: &Pt, out: &mut Pt) {
            self.0.add(&o.0, &mut out.0);
        }

        pub fn dbl_into(&self, out: &mut Pt) {
            self.0.double(&mut out.0);
        }

        pub fn is_identity(&self) -> bool {
            self.0.is_identity()
        }
    }
}

#[cfg(not(all(target_os = "zkvm", target_arch = "riscv32")))]
mod ec {
    use k256::elliptic_curve::group::Group;
    use k256::elliptic_curve::sec1::FromEncodedPoint;
    use k256::{AffinePoint, EncodedPoint, FieldBytes, ProjectivePoint};

    #[derive(Clone, Copy)]
    pub struct Pt(ProjectivePoint);

    impl Pt {
        pub const ID: Pt = Pt(ProjectivePoint::IDENTITY);

        pub fn from(p: &AffinePoint) -> Pt {
            Pt(ProjectivePoint::from(*p))
        }

        /// (x, y) if x < p, y < p and y² = x³ + 7
        pub fn from_xy(x: &[u8; 32], y: &[u8; 32]) -> Option<Pt> {
            let e = EncodedPoint::from_affine_coordinates(FieldBytes::from_slice(x), FieldBytes::from_slice(y), false);
            Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&e)).map(|p| Pt::from(&p))
        }

        pub fn neg(&self) -> Pt {
            Pt(-self.0)
        }

        pub fn add_into(&self, o: &Pt, out: &mut Pt) {
            out.0 = self.0 + o.0;
        }

        pub fn dbl_into(&self, out: &mut Pt) {
            out.0 = self.0.double();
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
    sha_aligned::<1>(45, |b| {
        b[0] = 0;
        b[1..33].copy_from_slice(pk);
        b[33..41].copy_from_slice(&u64b(bal));
        b[41..45].copy_from_slice(&u32b(nonce));
    })
}

pub fn node_hash(l: &[u8; 32], r: &[u8; 32], sl: u64, sr: u64) -> [u8; 32] {
    sha_aligned::<2>(81, |b| {
        b[0] = 1;
        b[1..33].copy_from_slice(l);
        b[33..65].copy_from_slice(r);
        b[65..73].copy_from_slice(&u64b(sl));
        b[73..81].copy_from_slice(&u64b(sr));
    })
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
    /// The touched leaves, ascending by index; an empty slot is `EMPTY`. Any other index is not in the input, and
    /// the set of indices is fixed once the witness is read.
    pub leaves: Vec<(u32, Leaf)>,
}

impl AccountTree {
    pub fn new(d: u32) -> R<Self> {
        ensure(d <= 32, "depth")?;
        let mut empty = vec![(leaf_hash(&[0; 32], 0, 0), 0)];
        for _ in 0..d {
            let (h, _) = *empty.last().unwrap();
            empty.push((node_hash(&h, &h, 0, 0), 0));
        }
        Ok(AccountTree { d, empty, sibs: vec![Vec::new(); d as usize + 1], leaves: Vec::new() })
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
        t.leaves.reserve(leaves.len());
        for (i, l) in leaves {
            ensure(last.map_or(true, |p| *i > p), "leaf indices not ascending")?;
            ensure((*i as u64) < (1u64 << d), "leaf index beyond depth")?;
            t.leaves.push((*i, *l));
            last = Some(*i);
        }
        Ok(t)
    }

    fn sib(&self, lvl: usize, pos: u64) -> &Node {
        let v = &self.sibs[lvl];
        v.binary_search_by_key(&pos, |(p, _)| *p).map_or(&self.empty[lvl], |k| &v[k].1)
    }

    fn pos(&self, idx: u32) -> R<usize> {
        self.leaves.binary_search_by_key(&idx, |(i, _)| *i).map_err(|_| BatchRejected("account not in the witness"))
    }

    /// Overwrite a leaf of the witness.
    pub fn set(&mut self, idx: u32, pk: [u8; 32], bal: u64, nonce: u32) -> R<()> {
        let k = self.pos(idx)?;
        self.leaves[k].1 = Leaf { pk, bal, nonce };
        Ok(())
    }

    /// The root over the touched leaves and the witness siblings, level by level: a node whose two children are both
    /// on touched paths combines them, otherwise the other child comes from the witness or is empty. Each node is
    /// hashed once per call, so paths that share upper levels are not recomputed leaf by leaf. A level is written over
    /// the one below it in place.
    pub fn root(&self) -> R<Node> {
        if self.leaves.is_empty() {
            return Ok(*self.sib(self.d as usize, 0));
        }
        fn parent(l: &Node, r: &Node) -> R<Node> {
            let s = l.1.checked_add(r.1).ok_or(BatchRejected("sum overflow"))?;
            Ok((node_hash(&l.0, &r.0, l.1, r.1), s))
        }
        let mut cur: Vec<(u64, Node)> =
            self.leaves.iter().map(|(i, l)| (*i as u64, (leaf_hash(&l.pk, l.bal, l.nonce), l.bal))).collect();
        for lvl in 0..self.d as usize {
            let (mut k, mut m) = (0, 0);
            while k < cur.len() {
                let pos = cur[k].0;
                let node = if pos % 2 == 1 {
                    parent(self.sib(lvl, pos - 1), &cur[k].1)?
                } else if k + 1 < cur.len() && cur[k + 1].0 == pos + 1 {
                    k += 1;
                    parent(&cur[k - 1].1, &cur[k].1)?
                } else {
                    parent(&cur[k].1, self.sib(lvl, pos + 1))?
                };
                cur[m] = (pos / 2, node);
                m += 1;
                k += 1;
            }
            cur.truncate(m);
        }
        Ok(cur[0].1)
    }

    fn leaf(&self, idx: u32) -> R<Leaf> {
        Ok(self.leaves[self.pos(idx)?].1)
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
    const TAG: &[u8; 22] = b"gsr-bridge/v1/transfer";
    sha_aligned::<2>(102, |b| {
        b[..22].copy_from_slice(TAG);
        b[22..54].copy_from_slice(bid);
        b[54..58].copy_from_slice(&u32b(frm));
        b[58..90].copy_from_slice(to_pk);
        b[90..98].copy_from_slice(&u64b(amount));
        b[98..102].copy_from_slice(&u32b(nonce));
    })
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
    // transfer and withdrawal signatures (pk, msg, sig), checked together after the loops (a bad one rejects the batch
    // either way), and what a bad one rejects as
    let n_sigs = b.transfers.len() + b.withdrawals.len();
    let mut sigs: Vec<([u8; 32], [u8; 32], [u8; 64])> = Vec::with_capacity(n_sigs);
    let mut why: Vec<&'static str> = Vec::with_capacity(n_sigs);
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
        sigs.push((l.pk, transfer_msg(bid, x.frm, &x.to_pk, x.amount, x.nonce), x.sig));
        why.push("bad transfer");
        t.set(x.frm, l.pk, l.bal - x.amount, l.nonce.checked_add(1).ok_or(BatchRejected("nonce overflow"))?)?;
        credit(&mut t, x.to, x.to_pk, x.amount)?;
    }
    for w in &b.withdrawals {
        let l = t.leaf(w.frm)?;
        ensure(w.nonce == l.nonce && l.bal >= w.amount, "bad withdrawal")?;
        sigs.push((l.pk, withdraw_msg(bid, w.frm, w.amount, &w.dest, w.nonce)?, w.sig));
        why.push("bad withdrawal");
        ensure(w.amount >= DUST && standard_dest(&w.dest), "non-standard withdrawal")?;
        let amount = sweep(l.bal, w.amount);
        t.set(w.frm, l.pk, l.bal - amount, l.nonce.checked_add(1).ok_or(BatchRejected("nonce overflow"))?)?;
        wds.push((amount, w.dest.clone()));
    }
    if !verify_schnorr_batch(&sigs, lift) {
        // name the first bad signature, as when each was checked in place
        return Err(BatchRejected(sigs.iter().zip(&why).find(|((pk, m, s), _)| !verify_schnorr(pk, s, m)).map_or("bad signature", |x| x.1)));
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
    // the witness's leaves keep their indices and order, so `before` lines up with `t.leaves`
    let changed: Vec<usize> = (0..before.len()).filter(|&k| t.leaves[k].1 != before[k].1).collect();
    ensure(!changed.iter().any(|&k| (1..DUST).contains(&t.leaves[k].1.bal)), "dust balance")?;
    // DA (SPEC §8, Q5): each changed leaf as a change against its value before the batch. A key is written only for a
    // slot that was empty: credit never changes the key of a taken slot, and nonces only grow.
    let mut da = Vec::new();
    varint(&mut da, changed.len() as u64);
    let mut prev = 0;
    for &k in &changed {
        let ((i, l), b) = (&t.leaves[k], &before[k].1);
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
        let n = self.u32()? as usize;
        // every item takes at least one byte, so the rest of the input bounds the allocation
        let mut v = Vec::with_capacity(n.min(self.0.len()));
        for _ in 0..n {
            v.push(f(self)?);
        }
        Ok(v)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar(tag: &[u8], i: usize) -> Scalar {
        <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(sha(&[tag, &u32b(i as u32)])))
    }

    /// The signed-digit MSM against k256: Σ k_i·(r_i·G) − (Σ k_i r_i)·G is the identity, and is not once one scalar is
    /// off by one. The sizes give window widths from 2 to 9 bits; the scalars mix 256-bit, 128-bit (the batch check's
    /// a_i), zero, n − 1 (every digit negative, carries all the way up) and 0x80 bytes (digits exactly 2^(c-1)).
    #[test]
    fn msm_matches_k256() {
        for n in [1, 2, 3, 5, 9, 17, 40, 120, 300, 700, 1500] {
            let mut terms = Vec::new();
            let mut total = Scalar::ZERO;
            for i in 0..n {
                let r = scalar(b"point", 1000 * n + i);
                let k = match i % 5 {
                    0 => scalar(b"k", i),
                    1 => {
                        let mut b = [0u8; 32];
                        b[16..].copy_from_slice(&sha(&[b"a", &u32b(i as u32)])[..16]);
                        Scalar::from_repr(b.into()).unwrap()
                    }
                    2 => Scalar::ZERO,
                    3 => -Scalar::ONE,
                    _ => Scalar::from_repr([0x80u8; 32].into()).unwrap(),
                };
                terms.push((ec::Pt::from(&(ProjectivePoint::GENERATOR * r).to_affine()), k));
                total += k * r;
            }
            terms.push((ec::Pt::from(&AffinePoint::GENERATOR), -total));
            assert!(msm(&terms), "n = {n}");
            terms[n / 2].1 += Scalar::ONE;
            assert!(!msm(&terms), "n = {n}, perturbed");
        }
    }
}
