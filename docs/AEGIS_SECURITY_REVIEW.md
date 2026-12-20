# EQEE-X Aegis Independent Security and Mathematical Review (C155)

Status: **PRIVATE — DO NOT PUSH TO PUBLIC `bnssaanirudh/EQEE`**.
> Note: Tests and derivations below do **not** constitute a machine-checked formal proof (e.g., Lean/Coq) of the entire Python implementation.

## 1. Mathematical Soundness Derivations

1. **Exact sign-aware interval gate (`aegis_types.py`, `aegis_constraints.py`):**
   - For $g(x) = b + \sum_j c_j x_j$ with $x_j \in [\ell_j, u_j]$ over an independent product box, exact extrema are:
     $$g_{\min} = b + \sum_{c_j > 0} c_j \ell_j + \sum_{c_j < 0} c_j u_j, \qquad g_{\max} = b + \sum_{c_j > 0} c_j u_j + \sum_{c_j < 0} c_j \ell_j.$$
   - `PASS` iff $g_{\max} \le 0$ for every constraint; `FAIL` iff $\exists g$ with $g_{\min} > 0$; else `ABSTAIN`. Under the box invariant, `PASS` implies $g(x^*) \le 0$ for all true $x^*$ in the box (`false_PASS = 0` verified across 400 trials / 9,084 box points in `test_aegis_c19.py`).
2. **Exact hypergeometric discrepancy upper bound (`aegis_audit.py`):**
   - Given finite population $N$, true disagreements $D \in [0, N]$, uniform sample without replacement of size $m$, observed disagreements $X$:
     $$P_D(X \le x) = \sum_{t=\max(0, m-(N-D))}^{\min(x, m, D)} \frac{\binom{D}{t}\binom{N-D}{m-t}}{\binom{N}{m}}.$$
   - Defining $U(N, m, x, \alpha) = \max\{D \in [x, N-m+x] : P_D(X \le x) \ge \alpha\}$ ensures by monotonicity of $P_D(X \le x)$ in $D$ that $P_D(D > U(N, m, X, \alpha)) \le \alpha$ for **every** $D \in [0, N]$ (`test_aegis_c110.py`: 5,352 exact cases).
   - Conditioned on $D \le U$, letting $a = \sum_{i \in S} r_i$ and $\hat{R}_{\text{corr}} = R + \sum_{i \in S}(t_i - r_i)$: remaining disagreements outside $S$ are at most $U - x$, bounded by unobserved ones $R - a$ (downward) and unobserved zeros $(N - m) - (R - a)$ (upward) (`test_aegis_c110.py`: 36,392 exact covered-world checks).
3. **Deduplicated union bound across scenarios (`aegis_promotion.py`, `aegis_risk.py`):**
   - For distinct pre-allocated audit events $E_1, \dots, E_r$ with $\alpha_j$ reserved irrevocably before drawing samples: $\Pr(\bigcup_j \neg E_j) \le \sum_{j=1}^r \alpha_j \le \alpha_{\text{limit}}$ **without requiring independence between $E_j$**. Counting each unique `risk_event_id` once across all scenarios and constraints is mathematically sound; invalidated/failed/discarded attempts remain charged in `RiskLedger` so adaptive selection bias cannot evade the union bound.
4. **Pedersen + CDS94 1-out-of-2 HVZK binary-sum proof (`aegis_zk_sum.py`):**
   - Under the Discrete Log assumption on NIST P-256 and SHA-256 as a Random Oracle, each CDS94 OR-proof establishes knowledge of $r_i$ opening either $C_i$ or $C_i - G$ to $0 \cdot G + r_i H$, proving $b_i \in \{0, 1\}$. Homomorphically, $\sum_i C_i - R G = (\sum_i r_i) H$, and the Schnorr opening proves exact sum consistency $\sum_i b_i = R$. Special soundness + honest-verifier zero knowledge hold per standard CDS94/Schnorr theorems.

## 2. Trust Boundaries and Counterexample Findings
- **Counterexample 1 (Adaptive retry):** Without `RiskLedger`, 20 unbudgeted retries under `N=100, m=20, D=45, alpha=1/20` yielded `23/50 (46%)` false under-bounds (`runs/aegis-phase06/study_results.json` Exp 5).
- **Counterexample 2 (Shared runtime domain):** Sharing `R` between primary and audit collapses `k=1` to `[0, 2000] ABSTAIN` (Exp 4).
- **Counterexample 3 (Single-field & per-client overhead):** 100 individual signed JSON reports cost `54,902 B` vs `1,000 B` packed bits (`54.9×`); `N=10` Pedersen+CDS94 proof costs `2,119 B` vs `2 B` raw (`1,059×`).
- **Counterexample 4 (Unnormalized polarity):** White-background FEMNIST (`mean=0.976`) gave `4.04%` MLP accuracy until polarity inversion was applied.

## 3. Unsupported Threat Models & Residual Risks
- Compromised ML inference inside all independent reference evaluators simultaneously.
- Compromised key administrator, manifest registry, or OS CSPRNG.
- Hardware side channels, physical attacks, or TEE firmware bugs (no TEE root installed).
- Distributed multi-host Byzantine consensus / network partitions beyond single-host SQLite WAL.
- Non-DP metadata/timing/aggregate leakage unless optional `LaplaceDPLedger` is explicitly opted into (with widened bounds).
- External deployment side effects after post-hoc certificate invalidation require operator rollback.
