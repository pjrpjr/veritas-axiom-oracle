/-
  VeritasAxiomCompiler.lean
  Pillar 2 (P2_SPEAR_SHIELD_LEAN4_CLEARINGHOUSE): Machine-checked formal truth
  compiler across Prediction-Market Marginal Polytopes, SEC GAAP Conservation,
  and DeFi Flash-Loan / Protocol Safety Invariants.

  Pure Lean 4 standard library (`Init` only):
  - ZERO `sorry` / `sorryAx`
  - ZERO custom `axiom`
  - ZERO `native_decide` / `Lean.ofReduceBool`
-/

namespace VeritasAxiomCompiler

/-! ## 1. Prediction-Market Marginal Polytope Arbitrage Theorems -/

/-- Exact fixed-point tick scale (1,000,000 ticks = $1.000000). -/
def TICK_SCALE : Int := 1000000

/-- Sum of ask prices across all legs of a prediction-market basket (exact integer ticks). -/
def polytopeAskSum : List Int → Int
  | [] => 0
  | a :: rest => a + polytopeAskSum rest

/-- Sum of bid prices across all legs of a prediction-market basket (exact integer ticks). -/
def polytopeBidSum : List Int → Int
  | [] => 0
  | b :: rest => b + polytopeBidSum rest

/-- Total realized payoff of a 1-unit basket across indices `0 .. n-1` in world `world`. -/
def basketPayoutAt (n : Nat) (world : Nat → Bool) (payout : Int) : Int :=
  match n with
  | 0 => 0
  | k + 1 => (if world k then payout else 0) + basketPayoutAt k world payout

/-- Exhaustive mutually exclusive partition: exactly one leg `i < n` resolves true. -/
def IsExhaustiveMutexWorld (n : Nat) (world : Nat → Bool) : Prop :=
  ∃ i, i < n ∧ world i = true ∧ ∀ j, j < n → j ≠ i → world j = false

/-- Mutually exclusive (possibly non-exhaustive): at most one leg `i < n` resolves true. -/
def IsAtMostOneMutexWorld (n : Nat) (world : Nat → Bool) : Prop :=
  ∀ i j, i < n → j < n → world i = true → world j = true → i = j

/-- Realized PnL of a cross-venue paired book (Long YES on Venue A + Long NO on Venue B). -/
def crossVenuePairedPnl {α : Type} (resA resB : α → Bool) (payout cost : Int) (w : α) : Int :=
  (if resA w then payout else 0) + (if !resB w then payout else 0) - cost

theorem polytopeAskSum_append (xs ys : List Int) :
    polytopeAskSum (xs ++ ys) = polytopeAskSum xs + polytopeAskSum ys := by
  induction xs with
  | nil => simp [polytopeAskSum]
  | cons x rest ih =>
    simp only [List.cons_append, polytopeAskSum, ih]
    omega

theorem polytopeBidSum_append (xs ys : List Int) :
    polytopeBidSum (xs ++ ys) = polytopeBidSum xs + polytopeBidSum ys := by
  induction xs with
  | nil => simp [polytopeBidSum]
  | cons x rest ih =>
    simp only [List.cons_append, polytopeBidSum, ih]
    omega

theorem basketPayoutAt_eq_zero_of_uncovered
    (n : Nat) (world : Nat → Bool) (payout : Int)
    (hZero : ∀ i, i < n → world i = false) :
    basketPayoutAt n world payout = 0 := by
  induction n with
  | zero => rfl
  | succ k ih =>
    simp only [basketPayoutAt]
    have hk : world k = false := hZero k (Nat.lt_succ_self k)
    have hprev : ∀ i, i < k → world i = false := fun i hi => hZero i (Nat.lt_succ_of_lt hi)
    rw [hk, ih hprev]
    simp

theorem basketPayoutAt_eq_payout_of_mutex
    (n : Nat) (world : Nat → Bool) (payout : Int)
    (hMutex : IsExhaustiveMutexWorld n world) :
    basketPayoutAt n world payout = payout := by
  induction n with
  | zero =>
    rcases hMutex with ⟨i, hi, _, _⟩
    exact False.elim (Nat.not_lt_zero i hi)
  | succ k ih =>
    rcases hMutex with ⟨i, hi, hTrue, hOthers⟩
    simp only [basketPayoutAt]
    if hEq : i = k then
      subst hEq
      have hprev : ∀ j, j < i → world j = false := fun j hj =>
        hOthers j (Nat.lt_succ_of_lt hj) (Nat.ne_of_lt hj)
      rw [hTrue, basketPayoutAt_eq_zero_of_uncovered i world payout hprev]
      simp
    else
      have hiLt : i < k := by omega
      have hkFalse : world k = false := hOthers k (Nat.lt_succ_self k) (Ne.symm hEq)
      have hSub : IsExhaustiveMutexWorld k world :=
        ⟨i, hiLt, hTrue, fun j hj hne => hOthers j (Nat.lt_succ_of_lt hj) hne⟩
      rw [hkFalse, ih hSub]
      simp

theorem basketPayoutAt_le_payout_of_at_most_one
    (n : Nat) (world : Nat → Bool) (payout : Int)
    (hPayNonneg : payout ≥ 0)
    (hAtMostOne : IsAtMostOneMutexWorld n world) :
    basketPayoutAt n world payout ≤ payout := by
  induction n with
  | zero =>
    simp only [basketPayoutAt]
    omega
  | succ k ih =>
    simp only [basketPayoutAt]
    cases hk : world k with
    | false =>
      have hSub : IsAtMostOneMutexWorld k world := fun i j hi hj hwi hwj =>
        hAtMostOne i j (Nat.lt_succ_of_lt hi) (Nat.lt_succ_of_lt hj) hwi hwj
      have hPrev := ih hSub
      simp
      exact hPrev
    | true =>
      have hAllFalse : ∀ j, j < k → world j = false := by
        intro j hj
        cases hwj : world j with
        | false => rfl
        | true =>
          have hEq := hAtMostOne j k (Nat.lt_succ_of_lt hj) (Nat.lt_succ_self k) hwj hk
          omega
      rw [basketPayoutAt_eq_zero_of_uncovered k world payout hAllFalse]
      simp

/--
  For any mutually exclusive exhaustive partition where exactly one outcome pays `payout`
  and total basket ask cost `polytopeAskSum asks < payout`, buying 1 unit of every leg
  yields strictly positive guaranteed profit `payout - polytopeAskSum asks > 0` in every world.
-/
theorem mutex_long_arb_guaranteed_profit
    (asks : List Int) (payout : Int) (world : Nat → Bool)
    (hMutex : IsExhaustiveMutexWorld asks.length world)
    (hEdge : polytopeAskSum asks < payout) :
    basketPayoutAt asks.length world payout - polytopeAskSum asks = payout - polytopeAskSum asks ∧
    basketPayoutAt asks.length world payout - polytopeAskSum asks > 0 := by
  have hPay := basketPayoutAt_eq_payout_of_mutex asks.length world payout hMutex
  omega

/--
  If `polytopeBidSum bids > payout`, shorting the exhaustive mutually exclusive basket
  yields strictly positive guaranteed profit `polytopeBidSum bids - payout > 0` in every world.
-/
theorem mutex_short_arb_guaranteed_profit
    (bids : List Int) (payout : Int) (world : Nat → Bool)
    (hMutex : IsExhaustiveMutexWorld bids.length world)
    (hEdge : polytopeBidSum bids > payout) :
    polytopeBidSum bids - basketPayoutAt bids.length world payout = polytopeBidSum bids - payout ∧
    polytopeBidSum bids - basketPayoutAt bids.length world payout > 0 := by
  have hPay := basketPayoutAt_eq_payout_of_mutex bids.length world payout hMutex
  omega

/--
  Even without exhaustiveness, shorting a mutually exclusive basket (`IsAtMostOneMutexWorld`)
  with `polytopeBidSum bids > payout` guarantees strictly positive profit in every world.
-/
theorem mutex_short_at_most_one_arb_guaranteed_profit
    (bids : List Int) (payout : Int) (world : Nat → Bool)
    (hPayNonneg : payout ≥ 0)
    (hAtMostOne : IsAtMostOneMutexWorld bids.length world)
    (hEdge : polytopeBidSum bids > payout) :
    polytopeBidSum bids - basketPayoutAt bids.length world payout > 0 := by
  have hLe := basketPayoutAt_le_payout_of_at_most_one bids.length world payout hPayNonneg hAtMostOne
  omega

/--
  No-arbitrage certification for efficient exhaustive partitions:
  when `polytopeAskSum asks ≥ payout` and `polytopeBidSum bids ≤ payout`, neither the long
  nor short exhaustive mutex basket produces positive risk-free profit.
-/
theorem mutex_no_arb_certified
    (asks bids : List Int) (payout : Int) (world : Nat → Bool)
    (hMutexAsk : IsExhaustiveMutexWorld asks.length world)
    (hMutexBid : IsExhaustiveMutexWorld bids.length world)
    (hAskHigh : polytopeAskSum asks ≥ payout)
    (hBidLow : polytopeBidSum bids ≤ payout) :
    basketPayoutAt asks.length world payout - polytopeAskSum asks ≤ 0 ∧
    polytopeBidSum bids - basketPayoutAt bids.length world payout ≤ 0 := by
  have hPayA := basketPayoutAt_eq_payout_of_mutex asks.length world payout hMutexAsk
  have hPayB := basketPayoutAt_eq_payout_of_mutex bids.length world payout hMutexBid
  omega

/--
  Formal counterexample theorem for non-exhaustive long-basket leakage:
  if an uncovered world exists (all basket legs resolve `false`, so realized payout is `0`)
  and `polytopeAskSum asks > 0`, buying all legs loses exactly `-polytopeAskSum asks < 0`.
-/
theorem non_exhaustive_long_arb_leakage
    (asks : List Int) (payout : Int)
    (hCostPos : polytopeAskSum asks > 0) :
    ∃ world : Nat → Bool,
      (∀ i, i < asks.length → world i = false) ∧
      basketPayoutAt asks.length world payout - polytopeAskSum asks = -polytopeAskSum asks ∧
      basketPayoutAt asks.length world payout - polytopeAskSum asks < 0 := by
  refine ⟨fun _ => false, fun _ _ => rfl, ?_, ?_⟩
  · rw [basketPayoutAt_eq_zero_of_uncovered asks.length (fun _ => false) payout (fun _ _ => rfl)]
    omega
  · rw [basketPayoutAt_eq_zero_of_uncovered asks.length (fun _ => false) payout (fun _ _ => rfl)]
    omega

/--
  S01-29 cross-venue resolution-clause divergence risk:
  if two venues admit a divergent world `w` where `resA w = false ∧ resB w = true`
  and paired position entry cost `cost > 0`, then `YES_A + NO_B` loses exactly `-cost < 0`.
-/
theorem cross_venue_clause_divergence_risk
    {α : Type} (resA resB : α → Bool) (payout cost : Int)
    (hCostPos : cost > 0)
    (hDiv : ∃ w : α, resA w = false ∧ resB w = true) :
    ∃ w : α,
      resA w ≠ resB w ∧
      crossVenuePairedPnl resA resB payout cost w = -cost ∧
      crossVenuePairedPnl resA resB payout cost w < 0 := by
  rcases hDiv with ⟨w, hA, hB⟩
  refine ⟨w, ?_, ?_, ?_⟩
  · rw [hA, hB]
    decide
  · simp [crossVenuePairedPnl, hA, hB]
  · simp [crossVenuePairedPnl, hA, hB]
    omega

/--
  Positive counterpart of S01-29: under strict clause equivalence (`∀ w, resA w = resB w`)
  and entry cost `cost < payout`, `YES_A + NO_B` yields strictly positive profit `payout - cost > 0`
  in every world `w`.
-/
theorem cross_venue_equivalent_clause_arb
    {α : Type} (resA resB : α → Bool) (payout cost : Int)
    (hEquiv : ∀ w : α, resA w = resB w)
    (hEdge : cost < payout) :
    ∀ w : α,
      crossVenuePairedPnl resA resB payout cost w = payout - cost ∧
      crossVenuePairedPnl resA resB payout cost w > 0 := by
  intro w
  have hEq := hEquiv w
  cases hB : resB w with
  | false =>
    rw [hB] at hEq
    simp [crossVenuePairedPnl, hEq, hB]
    omega
  | true =>
    rw [hB] at hEq
    simp [crossVenuePairedPnl, hEq, hB]
    omega

/--
  Monotone strike-ladder implication arbitrage:
  when `highHit w = true → lowHit w = true` (e.g., BTC hitting a higher strike implies hitting
  a lower strike) and `bidHigh > askLow`, buying `lowHit` at `askLow` and shorting `highHit`
  at `bidHigh` yields strictly positive profit in every world `w`.
-/
theorem implication_ladder_arb_guaranteed_profit
    {α : Type} (lowHit highHit : α → Bool) (payout askLow bidHigh : Int)
    (hPayNonneg : payout ≥ 0)
    (hImpl : ∀ w : α, highHit w = true → lowHit w = true)
    (hInv : bidHigh > askLow) :
    ∀ w : α,
      ((if lowHit w then payout else 0) - askLow) +
      (bidHigh - (if highHit w then payout else 0)) > 0 := by
  intro w
  cases hHigh : highHit w with
  | true =>
    have hLow : lowHit w = true := hImpl w hHigh
    simp [hLow]
    omega
  | false =>
    cases hLow : lowHit w with
    | true =>
      simp
      omega
    | false =>
      simp
      omega

/--
  Multi-outcome combinatorial ladder implication transitivity:
  if `highHit → midHit` and `midHit → lowHit` across all worlds `w`, then
  (1) `highHit → lowHit` holds transitively, and
  (2) whenever `bidHigh > askLow` and `payout ≥ 0`, buying `lowHit` at `askLow`
  and shorting `highHit` at `bidHigh` yields strictly positive profit in every world `w`.
-/
theorem ladder_implication_transitivity
    {α : Type} (lowHit midHit highHit : α → Bool) (payout askLow bidHigh : Int)
    (hPayNonneg : payout ≥ 0)
    (hHighMid : ∀ w : α, highHit w = true → midHit w = true)
    (hMidLow : ∀ w : α, midHit w = true → lowHit w = true)
    (hInv : bidHigh > askLow) :
    (∀ w : α, highHit w = true → lowHit w = true) ∧
    (∀ w : α,
      ((if lowHit w then payout else 0) - askLow) +
      (bidHigh - (if highHit w then payout else 0)) > 0) := by
  have hTrans : ∀ w : α, highHit w = true → lowHit w = true :=
    fun w hHigh => hMidLow w (hHighMid w hHigh)
  exact ⟨hTrans, implication_ladder_arb_guaranteed_profit lowHit highHit payout askLow bidHigh hPayNonneg hTrans hInv⟩

/--
  General `k`-step combinatorial strike-ladder implication transitivity by induction:
  if every adjacent pair satisfies `hits (i + 1) w = true → hits i w = true`,
  then for all `i ≤ j`, `hits j w = true → hits i w = true`.
-/
theorem ladder_chain_implication_monotone
    {α : Type} (hits : Nat → α → Bool)
    (hAdj : ∀ i (w : α), hits (i + 1) w = true → hits i w = true)
    (i j : Nat) (hLe : i ≤ j) (w : α) :
    hits j w = true → hits i w = true := by
  induction j with
  | zero =>
    have hi : i = 0 := by omega
    subst hi
    exact id
  | succ k ih =>
    intro hSucc
    if hEq : i = k + 1 then
      subst hEq
      exact hSucc
    else
      have hLeK : i ≤ k := by omega
      exact ih hLeK (hAdj k w hSucc)

/-! ## 2. SEC GAAP Accounting Conservation Theorems -/

/-- Extended GAAP balance sheet identity including mezzanine/temporary equity and minority interest. -/
def BalanceSheetConserved (assets liabilities tempEq equity minorityInterest : Int) : Prop :=
  assets = liabilities + tempEq + equity + minorityInterest

/-- Exact integer formulation of the 12% Sloan accrual conservation threshold: `(NI - OCF) / Assets ≤ 12/100`. -/
def SloanAccrualConserved (netIncome ocf assets : Int) : Prop :=
  assets > 0 ∧ 100 * (netIncome - ocf) ≤ 12 * assets

/-- Exact integer formulation of the 25% Receivables-vs-Revenue growth co-movement bound. -/
def ARRevenueCoMovementConserved (currAR prevAR rev prevRev : Int) : Prop :=
  prevAR > 0 ∧ prevRev > 0 ∧
  100 * ((currAR - prevAR) * prevRev - (rev - prevRev) * prevAR) ≤ 25 * prevAR * prevRev

/-- Exact bond-indenture restricted-subsidiary transfer cap invariant. -/
def BondCovenantConserved (unrestrictedTransfers restrictedCap : Int) : Prop :=
  unrestrictedTransfers ≤ restrictedCap

/-- Fundamental GAAP balance sheet conservation law. -/
theorem gaap_balance_sheet_conservation (assets liabilities equity : Int) :
    assets = liabilities + equity ↔ assets - liabilities - equity = 0 := by
  constructor <;> intro h <;> omega

/-- Extended GAAP balance sheet conservation with temporary equity and non-controlling interest. -/
theorem gaap_extended_balance_sheet_conservation
    (assets liabilities tempEq equity minorityInterest : Int) :
    BalanceSheetConserved assets liabilities tempEq equity minorityInterest ↔
    assets - (liabilities + tempEq + equity + minorityInterest) = 0 := by
  unfold BalanceSheetConserved
  constructor <;> intro h <;> omega

/-- Formal falsification certificate when reported XBRL balance sheet identity gap is non-zero. -/
theorem gaap_balance_sheet_breach_certified
    (assets liabilities tempEq equity minorityInterest : Int)
    (hGap : assets - (liabilities + tempEq + equity + minorityInterest) ≠ 0) :
    ¬ BalanceSheetConserved assets liabilities tempEq equity minorityInterest := by
  unfold BalanceSheetConserved
  omega

/--
  Formal falsification of the 12% Sloan accrual conservation axiom using exact integer arithmetic:
  when `assets > 0` and `100 * (netIncome - ocf) > 12 * assets`, conservation fails with strictly positive excess.
-/
theorem gaap_sloan_accrual_breach_certified
    (netIncome ocf assets : Int)
    (hAssetsPos : assets > 0)
    (hBreach : 100 * (netIncome - ocf) > 12 * assets) :
    ¬ SloanAccrualConserved netIncome ocf assets ∧
    assets > 0 ∧
    100 * (netIncome - ocf) - 12 * assets > 0 := by
  refine ⟨fun hCons => absurd hCons.2 (by omega), hAssetsPos, by omega⟩

/--
  Formal falsification of the 25% AR-vs-Revenue growth co-movement axiom (V5-010):
  cross-multiplied exact integer inequality with zero floating-point drift.
-/
theorem gaap_ar_revenue_divergence_breach_certified
    (currAR prevAR rev prevRev : Int)
    (hPrevAR : prevAR > 0)
    (hPrevRev : prevRev > 0)
    (hBreach : 100 * ((currAR - prevAR) * prevRev - (rev - prevRev) * prevAR) > 25 * prevAR * prevRev) :
    ¬ ARRevenueCoMovementConserved currAR prevAR rev prevRev ∧
    prevAR * prevRev > 0 ∧
    100 * ((currAR - prevAR) * prevRev - (rev - prevRev) * prevAR) - 25 * prevAR * prevRev > 0 := by
  refine ⟨fun hCons => absurd hCons.2.2 (by omega), Int.mul_pos hPrevAR hPrevRev, by omega⟩

/--
  Formal bond-covenant basket overflow certificate:
  when `unrestrictedTransfers > restrictedCap`, proves covenant breach and strictly positive overflow.
-/
theorem bond_covenant_basket_breach_certified
    (unrestrictedTransfers restrictedCap : Int)
    (hOverflow : unrestrictedTransfers > restrictedCap) :
    ¬ BondCovenantConserved unrestrictedTransfers restrictedCap ∧
    unrestrictedTransfers - restrictedCap > 0 := by
  constructor
  · intro hCons
    unfold BondCovenantConserved at hCons
    omega
  · omega

/-! ## 3. DeFi Flash-Loan & Protocol Safety Invariants -/

/--
  Atomic flash-loan profitability and solvency invariant (matches `VeritasFlashPredator.sol`):
  if `balanceAfter ≥ principal + fee + minProfit` and `repay = principal + fee`,
  then post-repayment balance retains at least `minProfit`.
-/
theorem flash_loan_atomic_solvency
    (balanceAfter principal fee minProfit repay : Int)
    (hSolv : balanceAfter ≥ principal + fee + minProfit)
    (hRepay : repay = principal + fee) :
    balanceAfter - repay ≥ minProfit := by
  omega

/-- Unsigned `Nat` (`uint256`) flash-loan solvency proving both non-underflow repayment and profit floor. -/
theorem flash_loan_nat_solvency
    (balanceAfter principal fee minProfit repay : Nat)
    (hSolv : balanceAfter ≥ principal + fee + minProfit)
    (hRepay : repay = principal + fee) :
    repay ≤ balanceAfter ∧ balanceAfter - repay ≥ minProfit := by
  omega

/--
  Exact integer liquidation non-underflow invariant:
  enforcing `seized ≤ collateral` and `repaid ≤ debt` guarantees non-negative post-liquidation state.
-/
theorem liquidation_underflow_guard
    (collateral seized debt repaid : Int)
    (hCol : seized ≤ collateral)
    (hDebt : repaid ≤ debt) :
    collateral - seized ≥ 0 ∧ debt - repaid ≥ 0 := by
  omega

/-- Unsigned `Nat` (`uint256`) liquidation conservation invariant (no saturating subtraction loss). -/
theorem liquidation_nat_exact_conservation
    (collateral seized debt repaid : Nat)
    (hCol : seized ≤ collateral)
    (hDebt : repaid ≤ debt) :
    (collateral - seized) + seized = collateral ∧ (debt - repaid) + repaid = debt := by
  omega

/--
  Exact fixed-point floor fee rounding invariant over `Nat`:
  (1) Dust truncation condition: when `accrued * rateBps < denom`, integer division floors fee to `0`.
  (2) Fee bound: when `rateBps ≤ denom`, protocol fee never exceeds `accrued`.
-/
theorem floor_fee_rounding_bound
    (accrued rateBps denom : Nat)
    (hDenomPos : denom > 0) :
    (accrued * rateBps < denom → (accrued * rateBps) / denom = 0) ∧
    (rateBps ≤ denom → (accrued * rateBps) / denom ≤ accrued) := by
  constructor
  · intro hLt
    exact Nat.div_eq_of_lt hLt
  · intro hRate
    have hMul : accrued * rateBps ≤ accrued * denom := Nat.mul_le_mul_left accrued hRate
    have hDiv : (accrued * rateBps) / denom ≤ (accrued * denom) / denom := Nat.div_le_div_right hMul
    rw [Nat.mul_div_cancel accrued hDenomPos] at hDiv
    exact hDiv

/--
  Spear x Shield clearinghouse settlement split conservation:
  releasing a `splitBps / denom` settlement fee from a buyer deposit never exceeds `deposit`
  and never reduces protocol escrow below `preEscrow`.
-/
theorem spear_shield_settlement_lock
    (preEscrow deposit splitBps denom : Nat)
    (hDenomPos : denom > 0)
    (hSplit : splitBps ≤ denom) :
    (deposit * splitBps) / denom ≤ deposit ∧
    preEscrow + deposit - (deposit * splitBps) / denom ≥ preEscrow := by
  have hBound : (deposit * splitBps) / denom ≤ deposit :=
    (floor_fee_rounding_bound deposit splitBps denom hDenomPos).2 hSplit
  constructor
  · exact hBound
  · omega

/-- Exact floored 2-hop DEX flash-loan return over `Nat` with fee rates `fee1, fee2` per `feeDenom`. -/
def twoHopFlashGrossReturn (principal buyPrice sellPrice fee1 fee2 feeDenom : Nat) : Nat :=
  (principal * sellPrice * (feeDenom - fee1) * (feeDenom - fee2)) / (buyPrice * feeDenom * feeDenom)

/-- Exact floored flash-loan repayment floor `(principal * (feeDenom + flashFee)) / feeDenom`. -/
def flashLoanRepayFloor (principal flashFee feeDenom : Nat) : Nat :=
  (principal * (feeDenom + flashFee)) / feeDenom

/--
  Multi-hop DEX flash-loan fee composition & break-even spread theorem:
  if `sellPrice * (feeDenom - fee1) * (feeDenom - fee2) ≤ buyPrice * (feeDenom + flashFee) * feeDenom`
  with `buyPrice > 0` and `feeDenom > 0`, then for ANY borrowed `principal : Nat`:
  (1) Exact cross-multiplied gross return is at most the exact repayment numerator;
  (2) Floored 2-hop DEX output never exceeds `flashLoanRepayFloor`, proving zero pre-gas arb exists.
-/
theorem flash_arb_fee_breakeven_bound
    (principal buyPrice sellPrice fee1 fee2 flashFee feeDenom : Nat)
    (hBuyPos : buyPrice > 0)
    (hDenomPos : feeDenom > 0)
    (hSpreadLe : sellPrice * (feeDenom - fee1) * (feeDenom - fee2) ≤
                 buyPrice * (feeDenom + flashFee) * feeDenom) :
    principal * sellPrice * (feeDenom - fee1) * (feeDenom - fee2) ≤
      principal * buyPrice * (feeDenom + flashFee) * feeDenom ∧
    twoHopFlashGrossReturn principal buyPrice sellPrice fee1 fee2 feeDenom ≤
      flashLoanRepayFloor principal flashFee feeDenom := by
  have hScaled :
      principal * (sellPrice * (feeDenom - fee1) * (feeDenom - fee2)) ≤
      principal * (buyPrice * (feeDenom + flashFee) * feeDenom) :=
    Nat.mul_le_mul_left principal hSpreadLe
  have hExact :
      principal * sellPrice * (feeDenom - fee1) * (feeDenom - fee2) ≤
      principal * buyPrice * (feeDenom + flashFee) * feeDenom := by
    simpa [Nat.mul_assoc] using hScaled
  constructor
  · exact hExact
  · unfold twoHopFlashGrossReturn flashLoanRepayFloor
    have hDivLe :
        (principal * sellPrice * (feeDenom - fee1) * (feeDenom - fee2)) / (buyPrice * feeDenom * feeDenom) ≤
        (principal * buyPrice * (feeDenom + flashFee) * feeDenom) / (buyPrice * feeDenom * feeDenom) :=
      Nat.div_le_div_right hExact
    have hFactorPos : buyPrice * feeDenom > 0 := Nat.mul_pos hBuyPos hDenomPos
    have hNumEq :
        principal * buyPrice * (feeDenom + flashFee) * feeDenom =
        (buyPrice * feeDenom) * (principal * (feeDenom + flashFee)) := by
      ac_rfl
    have hDenEq :
        buyPrice * feeDenom * feeDenom =
        (buyPrice * feeDenom) * feeDenom := by
      ac_rfl
    rw [hNumEq, hDenEq, Nat.mul_div_mul_left _ _ hFactorPos] at hDivLe
    exact hDivLe

/--
  Positive counterpart of `flash_arb_fee_breakeven_bound`:
  when `principal > 0` and the 2-hop price ratio strictly exceeds composed DEX + flash-loan fees,
  exact cross-multiplied 2-hop return strictly exceeds flash-loan repayment.
-/
theorem flash_arb_two_hop_positive_spread
    (principal buyPrice sellPrice fee1 fee2 flashFee feeDenom : Nat)
    (hPrinPos : principal > 0)
    (hSpreadGt : sellPrice * (feeDenom - fee1) * (feeDenom - fee2) >
                 buyPrice * (feeDenom + flashFee) * feeDenom) :
    principal * sellPrice * (feeDenom - fee1) * (feeDenom - fee2) >
      principal * buyPrice * (feeDenom + flashFee) * feeDenom := by
  have hStrict :
      principal * (buyPrice * (feeDenom + flashFee) * feeDenom) <
      principal * (sellPrice * (feeDenom - fee1) * (feeDenom - fee2)) :=
    Nat.mul_lt_mul_of_pos_left hSpreadGt hPrinPos
  simpa [Nat.mul_assoc] using hStrict

/--
  Fixed-point health factor scaled by `wad` (e.g., `10^18` on Aave V3):
  `HF = (collateralBase * liqThresholdBps * wad) / (debtBase * bpsDenom)`.
-/
def scaledHealthFactor (collateralBase liqThresholdBps debtBase bpsDenom wad : Nat) : Nat :=
  (collateralBase * liqThresholdBps * wad) / (debtBase * bpsDenom)

/-- Exact integer Aave V3 / Morpho Blue liquidation eligibility predicate (`HF < 1.0`). -/
def IsLiquidatablePosition (collateralBase liqThresholdBps debtBase bpsDenom : Nat) : Prop :=
  debtBase > 0 ∧ collateralBase * liqThresholdBps < debtBase * bpsDenom

/--
  Aave V3 / Morpho Blue liquidation health-factor threshold invariant:
  for any positive `debtBase`, `bpsDenom`, and fixed-point scale `wad` (e.g., `10^18`),
  a borrower position is liquidatable (`collateralBase * liqThresholdBps < debtBase * bpsDenom`)
  if and only if its exact integer-floored `scaledHealthFactor < wad`.
-/
theorem health_factor_liquidation_eligibility
    (collateralBase liqThresholdBps debtBase bpsDenom wad : Nat)
    (hDebtPos : debtBase > 0)
    (hBpsPos : bpsDenom > 0)
    (hWadPos : wad > 0) :
    IsLiquidatablePosition collateralBase liqThresholdBps debtBase bpsDenom ↔
      scaledHealthFactor collateralBase liqThresholdBps debtBase bpsDenom wad < wad := by
  have hDenPos : debtBase * bpsDenom > 0 := Nat.mul_pos hDebtPos hBpsPos
  unfold IsLiquidatablePosition scaledHealthFactor
  rw [Nat.div_lt_iff_lt_mul hDenPos]
  have hComm : wad * (debtBase * bpsDenom) = (debtBase * bpsDenom) * wad := Nat.mul_comm _ _
  rw [hComm]
  constructor
  · intro ⟨_, hLt⟩
    exact Nat.mul_lt_mul_of_pos_right hLt hWadPos
  · intro hMulLt
    exact ⟨hDebtPos, Nat.lt_of_mul_lt_mul_right hMulLt⟩

/--
  Solvent counterpart of `health_factor_liquidation_eligibility`:
  when `collateralBase * liqThresholdBps ≥ debtBase * bpsDenom`, the position is strictly
  non-liquidatable and `scaledHealthFactor ≥ wad`.
-/
theorem health_factor_solvent_non_liquidatable
    (collateralBase liqThresholdBps debtBase bpsDenom wad : Nat)
    (hDebtPos : debtBase > 0)
    (hBpsPos : bpsDenom > 0)
    (hWadPos : wad > 0)
    (hSolvent : collateralBase * liqThresholdBps ≥ debtBase * bpsDenom) :
    ¬ IsLiquidatablePosition collateralBase liqThresholdBps debtBase bpsDenom ∧
    scaledHealthFactor collateralBase liqThresholdBps debtBase bpsDenom wad ≥ wad := by
  have hNotLiq : ¬ IsLiquidatablePosition collateralBase liqThresholdBps debtBase bpsDenom := by
    intro hLiq
    exact Nat.not_lt.mpr hSolvent hLiq.2
  have hIff := health_factor_liquidation_eligibility collateralBase liqThresholdBps debtBase bpsDenom wad hDebtPos hBpsPos hWadPos
  have hNotLt : ¬ (scaledHealthFactor collateralBase liqThresholdBps debtBase bpsDenom wad < wad) :=
    fun hLt => hNotLiq (hIff.2 hLt)
  exact ⟨hNotLiq, Nat.le_of_not_lt hNotLt⟩

/-! ## 4. Commit-Reveal Blind-Proof Auction Escrow Conservation Theorems -/

/--
  Commit-Reveal VCG / exclusive blind-proof auction escrow conservation (`VeritasBlindProofAuction.sol`):
  with `treasuryFee = (deposit * gainshareBps) / denom` and `sellerPayout = deposit - treasuryFee`:
  (1) Exact split conservation: `sellerPayout + treasuryFee = deposit` (zero wei drift/creation);
  (2) Bounded treasury gainshare: `treasuryFee ≤ deposit`;
  (3) Settled reveal escrow invariance: `preEscrow + deposit - sellerPayout - treasuryFee = preEscrow`;
  (4) 100% buyer refund invariance on reveal expiry (`refundExpiredReveal`): `preEscrow + deposit - deposit = preEscrow`.
-/
theorem auction_escrow_conservation_and_split
    (preEscrow deposit gainshareBps denom : Nat)
    (hDenomPos : denom > 0)
    (hGainBound : gainshareBps ≤ denom) :
    let treasuryFee := (deposit * gainshareBps) / denom
    let sellerPayout := deposit - treasuryFee
    sellerPayout + treasuryFee = deposit ∧
    treasuryFee ≤ deposit ∧
    preEscrow + deposit - sellerPayout - treasuryFee = preEscrow ∧
    preEscrow + deposit - deposit = preEscrow := by
  dsimp only
  have hFeeLe : (deposit * gainshareBps) / denom ≤ deposit :=
    (floor_fee_rounding_bound deposit gainshareBps denom hDenomPos).2 hGainBound
  omega

/--
  Pull-over-push outbid escrow conservation (`bidExclusiveWindow` + `withdrawOutbidRefund`):
  when a strictly higher bid `newBid > prevBid` supersedes `prevBid`, withdrawing `prevBid`
  preserves exact escrow accounting (`preEscrow + prevBid + newBid - prevBid = preEscrow + newBid`)
  and strictly increases locked winning-bid escrow (`preEscrow + newBid > preEscrow + prevBid`).
-/
theorem auction_outbid_refund_conservation
    (preEscrow prevBid newBid : Nat)
    (hOutbid : newBid > prevBid) :
    preEscrow + prevBid + newBid - prevBid = preEscrow + newBid ∧
    preEscrow + newBid > preEscrow + prevBid := by
  omega

end VeritasAxiomCompiler
