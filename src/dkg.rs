//! Dealer-free setup of the regulator committee.
//!
//! The committee must hold Shamir shares of w = sk_A^{-1} while pk_A = sk_A * H is public.
//! A plain DKG yields shares of a random x with public X = x*H, so we set sk_A = x, pk_A = X and
//! obtain shares of x^{-1} by multiplicative masking (Bar-Ilan and Beaver):
//!   1. Feldman DKG for x and for a random mask k (degree t-1 each).
//!   2. Each holder j publishes mu_j = x_j * k_j together with M_j = x_j * K_j and a DLEQ proof that
//!      log_H(X_j) = log_{K_j}(M_j); everyone checks mu_j * H == M_j. The mu_j lie on a polynomial of
//!      degree 2t-2, so any 2t-1 valid values give mu = x*k at zero (this needs n >= 2t-1).
//!      mu reveals nothing about x because k is uniform.
//!   3. w_j = mu^{-1} k_j are shares of k/(xk) = x^{-1}; W_j = mu^{-1} K_j are public verification keys.
//! No party ever learns x, k or w.
use crate::crypto::*;
use curve25519_dalek_ng::ristretto::RistrettoPoint;
use curve25519_dalek_ng::scalar::Scalar;
use curve25519_dalek_ng::traits::Identity;
use merlin::Transcript;
use rand::rngs::OsRng;

pub fn poly_eval(coeffs: &[Scalar], x: &Scalar) -> Scalar {
    let mut acc = Scalar::zero();
    for c in coeffs.iter().rev() { acc = acc * x + c; }
    acc
}
pub fn lagrange_at_zero(xs: &[u64]) -> Vec<Scalar> {
    let xs: Vec<Scalar> = xs.iter().map(|&i| Scalar::from(i)).collect();
    (0..xs.len()).map(|i| {
        let (mut num, mut den) = (Scalar::one(), Scalar::one());
        for j in 0..xs.len() { if i != j { num *= xs[j]; den *= xs[j] - xs[i]; } }
        num * den.invert()
    }).collect()
}
/// Evaluate the Feldman commitment vector at index j: sum_k j^k * F_k.
fn commit_eval(f: &[RistrettoPoint], j: u64) -> RistrettoPoint {
    let x = Scalar::from(j); let mut xp = Scalar::one(); let mut acc = RistrettoPoint::identity();
    for c in f { acc += xp * c; xp *= x; }
    acc
}

/// Message counts and sizes of one run, for the evaluation.
#[derive(Debug, Default, Clone)]
pub struct DkgCost { pub broadcast_bytes: usize, pub p2p_bytes: usize, pub rounds: usize, pub complaints: usize }

pub struct DkgOutput { pub pk_a: RistrettoPoint, pub shares: Vec<(u64, Scalar)>, pub vks: Vec<RistrettoPoint>, pub t: usize, pub cost: DkgCost }

/// One Feldman sharing round run by every party, with share verification at every receiver.
/// `cheat` lets one dealer send a wrong share to one receiver, which the receiver detects.
fn feldman_round(p: &Params, n: usize, t: usize, cheat: Option<(usize, usize)>, cost: &mut DkgCost) -> Result<(Vec<Scalar>, Vec<RistrettoPoint>), String> {
    let polys: Vec<Vec<Scalar>> = (0..n).map(|_| (0..t).map(|_| Scalar::random(&mut OsRng)).collect()).collect();
    let comms: Vec<Vec<RistrettoPoint>> = polys.iter().map(|f| f.iter().map(|c| c * p.h()).collect()).collect();
    cost.broadcast_bytes += n * t * 32; cost.p2p_bytes += n * (n - 1) * 32;
    let mut qual = vec![true; n];
    let mut shares = vec![Scalar::zero(); n];
    for i in 0..n {
        for j in 0..n {
            let mut s = poly_eval(&polys[i], &Scalar::from((j + 1) as u64));
            if cheat == Some((i, j)) { s += Scalar::one(); }
            if s * p.h() != commit_eval(&comms[i], (j + 1) as u64) { cost.complaints += 1; qual[i] = false; }
            else { shares[j] += s; }
        }
    }
    // A dealer with a justified complaint is disqualified: remove its contribution everywhere.
    for i in 0..n { if !qual[i] { for j in 0..n { let s = poly_eval(&polys[i], &Scalar::from((j + 1) as u64)); if cheat != Some((i, j)) { shares[j] -= s; } } } }
    let agg: Vec<RistrettoPoint> = (0..t).map(|k| (0..n).filter(|&i| qual[i]).map(|i| comms[i][k]).fold(RistrettoPoint::identity(), |a, b| a + b)).collect();
    if qual.iter().filter(|&&q| q).count() < t { return Err("too few qualified dealers".into()); }
    cost.rounds += 2;
    Ok((shares, agg))
}

pub fn run_dkg(p: &Params, n: usize, t: usize, cheat: Option<(usize, usize)>) -> Result<DkgOutput, String> {
    run_dkg_with(p, n, t, cheat, &[])
}

/// As `run_dkg`, with the holders listed in `offline` silent in the product round (round 3).
/// They still receive their shares in rounds 1 and 2 and can compute w_j once mu is published.
pub fn run_dkg_with(p: &Params, n: usize, t: usize, cheat: Option<(usize, usize)>, offline: &[usize]) -> Result<DkgOutput, String> {
    if n < 2 * t - 1 { return Err(format!("inversion needs n >= 2t-1 (n={n}, t={t})")); }
    let mut cost = DkgCost::default();
    let (xs, fx) = feldman_round(p, n, t, cheat, &mut cost)?;
    let (ks, fk) = feldman_round(p, n, t, None, &mut cost)?;
    cost.rounds = 2; // the two sharings run in parallel: dealing round and complaint round
    let pk_a = fx[0];
    // Public per-holder keys X_j = x_j H and K_j = k_j H, derivable from the aggregated commitments.
    let xj: Vec<RistrettoPoint> = (1..=n as u64).map(|j| commit_eval(&fx, j)).collect();
    let kj: Vec<RistrettoPoint> = (1..=n as u64).map(|j| commit_eval(&fk, j)).collect();
    // Round 3: publish mu_j with M_j = x_j K_j and a DLEQ proof; verify each.
    let mut good: Vec<(u64, Scalar)> = vec![];
    for j in 0..n {
        if offline.contains(&j) { continue; }
        let mu = xs[j] * ks[j]; let m = xs[j] * kj[j];
        let mut t1 = Transcript::new(b"PPTV-RA/dkg/inv"); t1.append_u64(b"j", j as u64);
        let pr = prove_dleq(&mut t1, &xs[j], &p.h(), &xj[j], &kj[j], &m);
        let mut t2 = Transcript::new(b"PPTV-RA/dkg/inv"); t2.append_u64(b"j", j as u64);
        let ok = verify_dleq(&mut t2, &pr, &p.h(), &xj[j], &kj[j], &m) && mu * p.h() == m;
        cost.broadcast_bytes += 32 * 4 + 32;
        if ok { good.push(((j + 1) as u64, mu)); }
    }
    cost.rounds += 1;
    if good.len() < 2 * t - 1 { return Err("too few valid products".into()); }
    let sel = &good[..2 * t - 1];
    let lam = lagrange_at_zero(&sel.iter().map(|x| x.0).collect::<Vec<_>>());
    let mu: Scalar = sel.iter().zip(&lam).map(|((_, m), l)| m * l).sum();
    let mu_inv = mu.invert();
    let shares: Vec<(u64, Scalar)> = (0..n).map(|j| ((j + 1) as u64, mu_inv * ks[j])).collect();
    let vks: Vec<RistrettoPoint> = kj.iter().map(|k| mu_inv * k).collect();
    Ok(DkgOutput { pk_a, shares, vks, t, cost })
}
