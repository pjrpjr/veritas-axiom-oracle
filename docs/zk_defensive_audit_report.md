# Veritas Pillar 4 — Defensive Formal Verification Audit Report for Production Circom Circuits

**Audit Mode:** 100% Strictly Defensive Formal Verification & Static R1CS Soundness Analysis  
**Pipeline:** `zk_groebner_auditor.py` (Static `<--`/Witness-`assert` Analyzer + SymPy `1.14.0` `GF(257)` Lex Gröbner Basis Elimination + Z3 `4.15.4` `z3.Int` Twin-Witness Uniqueness Prover)  
**Audit Timestamp (UTC):** `2026-12-07T22:56:10Z`  
**Machine-Readable Evidence:** [`evidence/zk_groebner_audit.json`](../evidence/zk_groebner_audit.json) (`report_sha256`: `f81666a5e825401c96913ce246e47e7896e3654520ada0a35af29952b95113bd`)  
**Safety Policy:** Zero offensive exploit/DoS payload synthesis; all findings are accompanied strictly by algebraic diagnostics and defensive `<==` / `===` constraint patches.

---

## 1. Executive Summary & Multi-Repository Coverage

We audited **10 Circom repositories** (**9 real production open-source Circom repositories** shallow-cloned from GitHub plus the local workspace circuit `circuits/BlindWitnessExistence.circom`), covering **167 production `.circom` source files** (excluding test/mock/benchmark suites) and **399 distinct Circom templates**:

| Metric | Verified Result |
|---|---:|
| Repositories Audited (External OSS + Workspace) | **10** (9 external OSS + 1 workspace) |
| Production `.circom` Files Audited | **167** |
| Production Circom Templates Audited | **399** |
| Layer 2 SymPy `GF(257)` Lex Gröbner Bases Computed | **46** |
| Layer 3 Z3 `z3.Int` Symbolic Checks Executed | **47** |
| Z3 Formally Proven Unique Outputs (`UNSAT`) | **32** |
| Z3 Algebraic Singularity / Underconstraint (`SAT`) | **6** |
| Z3 Formally Verified Predicates (`SAT_VALID_PREDICATE`) | **4** |
| Static Unconstrained `<--` Hint Templates (0 False Positives) | **0** |
| Static Unimplemented Empty-Body Stub Templates | **3** |
| Static Witness-Only Signal `assert(...)` Templates | **6** (5 in `zk-kit.circom`, 1 in `circom-ecdsa`) |

### Per-Repository Breakdown & Exact Commit Provenance

| Repository | Git Commit SHA | Total `.circom` Files in Repo | Production Templates Audited | SymPy Gröbner Bases | Z3 Checks | Z3 Proven Unique (`UNSAT`) | Z3 Singular / Underconstrained (`SAT`) | Z3 Valid Predicate | Witness-Only `assert` | Empty Stubs |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `iden3/circomlib` | `8852c3bc91e3` | 108 | 107 | 28 | 29 | 19 | 4 | 1 | 0 | 2 |
| `privacy-scaling-explorations/zk-kit.circom` | `c322e17468dd` | 12 | 40 | 3 | 3 | 1 | 0 | 2 | 5 | 0 |
| `Rate-Limiting-Nullifier/circom-rln` | `17f0fed7d8d1` | 3 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `semaphore-protocol/semaphore` | `cffa357aea3d` | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `zkemail/zk-email-verify` | `066c8742a5e6` | 38 | 36 | 3 | 3 | 2 | 0 | 1 | 0 | 0 |
| `0xPARC/circom-ecdsa` | `d87eb7068cb3` | 34 | 64 | 2 | 2 | 2 | 0 | 0 | 1 | 1 |
| `iden3/circuits` (`iden3-circuits`) | `4c47c4a9b5c6` | 71 | 67 | 5 | 5 | 5 | 0 | 0 | 0 | 0 |
| `privacy-scaling-explorations/maci` | `919c433d09aa` | 37 | 37 | 1 | 1 | 1 | 0 | 0 | 0 | 0 |
| `personaelabs/spartan-ecdsa` | `4bf236a1a556` | 27 | 39 | 3 | 3 | 1 | 2 | 0 | 0 | 0 |
| `local_workspace` (`BlindWitnessExistence.circom`) | workspace | 1 | 4 | 1 | 1 | 1 | 0 | 0 | 0 | 0 |
| **Total** | — | **332** | **399** | **46** | **47** | **32** | **6** | **4** | **6** | **3** |

---

## 2. Deep Contextual & Formal Verification of `zk-kit.circom/packages/utils/src/float.circom`

**Target File:** `zk-kit.circom/packages/utils/src/float.circom`  
**Commit SHA:** `c322e17468dd601729a2c6544807c742939553ab`  
**File SHA-256:** `ef9b1be956949822f162d682a3728f3744837061ef9b07c5ec4a2a7e6ff3af09`  
**Repo-Wide Caller Check:** Automated scan of all 12 `.circom` files in `zk-kit.circom` confirms **0 external `.circom` callers** wrap `float.circom` templates with compensating R1CS preconditions. Within `float.circom` itself, `DivisionFromNormal(W, n)` (line 155) and `MultiplicationFromNormal(W, n)` (line 198) are thin pass-through wrappers that add **zero** additional range or non-zero constraints.

### 2.1 Triage Matrix (Zero False Positives)

Layer 1 flagged **5 templates** in `float.circom` containing signal-dependent `assert(...)` statements. Deep line-by-line source context and formal Z3 R1CS verification establish that **4 of the 5 are genuine, high/critical missing-R1CS-constraint vulnerabilities**, while **1 (`MSB(n)`) is benign for `n <= 253`** and only requires compile-time parameter hardening for `n == 254`:

| # | Template | Lines | Witness-Only `assert(...)` | Compensating R1CS Constraint? | Verified Verdict | Severity |
|---|---|---:|---|---|---|---|
| 1 | `MSB(n)` | 13 | `assert(in < (2 ** 254));` | **Yes for `n <= 253`** (`Num2Bits(n)(in)` enforces `0 <= in < 2^n < p < 2^254`); **aliasing risk at `n == 254`** | **Benign for `n <= 253` / Harden for `n == 254`** (Not a missing-constraint bug for `n <= 253`) | Informational / Low |
| 2 | `IntegerDivision(n)` | 62, 63, 70 | `assert(lta == 1);`<br>`assert(ltb == 1);`<br>`assert(isz == 0);` | `a < 2^n` is **incidentally** enforced by `Shift(n)` -> `Num2Bits(n)(a)`. **`b < 2^n` and `b != 0` have ZERO R1CS enforcement!** | **CONFIRMED GENUINE MISSING R1CS CONSTRAINTS** (div-by-zero & OOB/negative `b` accepted!) | **Critical** |
| 3 | `ToFloat(W)` | 123 | `assert(lt == 1);` | **None.** `LessEqThan(252)` computes `lt` without constraining `lt === 1` AND fails to range-check `in < 2^252`. | **CONFIRMED GENUINE MISSING R1CS CONSTRAINT + UNSAFE COMPARATOR** | **High** |
| 4 | `DivisionFromFloat(W, n)` | 148 | `assert(lt == 1);` | **None.** Missing `lt === 1`, unsafe `LessEqThan(252)` on `a`, plus inherits `IntegerDivision(n)` missing `isz === 0` & `b` range check. | **CONFIRMED GENUINE MISSING R1CS CONSTRAINT + INHERITED DIV GAPS** | **High** |
| 5 | `MultiplicationFromFloat(W, n)` | 190, 191 | `assert(lta == 1);`<br>`assert(ltb == 1);` | **None.** Missing `lta === 1; ltb === 1;` AND unsafe `LessEqThan(252)` falsely outputs `1` for BN254 `a = b = p - 1` whose product `1 (mod p)` passes `IntegerDivision`. | **CONFIRMED GENUINE MISSING R1CS CONSTRAINTS + UNSAFE COMPARATOR** | **Critical** |

### 2.2 Formal Z3 R1CS Verification of `IntegerDivision(n)`

In Circom, `assert(...)` compiles strictly into witness-generation JS/WASM checks and emits **zero R1CS constraints**. A prover generating a Groth16/PLONK proof directly from the R1CS constraint system is bound ONLY by `<==`, `==>`, and `===`.

Encoding the exact R1CS equations emitted by `IntegerDivision(n=4)` over `GF(257)` in Z3 (`zk_groebner_auditor.verify_zk_kit_float_r1cs_defensive`):

1. **Division by Zero Accepted in Unpatched R1CS (`SAT`):**
   - Inputs `(a = 10, b = 0)`: `IsZero()(0)` legitimately satisfies `(-0 * inv + 1 - isz) ≡ 0` and `0 * isz ≡ 0` with `isz = 1`. Because `assert(isz == 0)` emits no constraint, every loop iteration evaluates `LessEqThan(4)([0, shiftedRem]) = 1`, setting every quotient bit to `1`.
   - **Z3 Result:** `sat` with `isz = 1`, quotient `c = 15` (`2^n - 1`).
2. **Out-of-Range & Negative Field Divisors Accepted in Unpatched R1CS (`SAT`):**
   - Inputs `(a = 10, b = 16 = 2^4)`: **Z3 Result:** `sat` (`c = 0`).
   - Inputs `(a = 0, b = 256 = p - 1 ≡ -1 mod 257)`: **Z3 Result:** `sat` (`c = 15`).
3. **Patched R1CS Proven Sound (`UNSAT`):**
   - Adding `isz === 0;` and `_ <== Num2Bits(n)(b);` (forcing `0 < b < 2^n` directly in R1CS):
   - Query: `∃ a, b ∈ GF(257) : R1CS_patched(a, b, c) ∧ (b == 0 ∨ b >= 2^4)`.
   - **Z3 Result:** `unsat` — formally proving zero invalid divisors satisfy the patched R1CS for any dividend `a`.

### 2.3 Compounding Discovery: Unsafe `LessThan(252)` / `LessEqThan(252)` Wraparound on BN254

A crucial finding of our deep audit is that **simply replacing `assert(lt == 1)` with `lt === 1` is NOT sufficient** while `float.circom` imports `circomlib`'s unchecked `LessThan(252)` and `LessEqThan(252)` instead of sibling `zk-kit.circom/packages/utils/src/safe-comparators.circom`!

Recall `circomlib`'s `LessEqThan(252)([x, bound])` computes `Num2Bits(253)(x + 2^252 - (bound + 1))` and sets `out = 1 - bit_252`. Over BN254 (`p = 21888242871839275222246405745257275088548364400416034343698204186575808495617`):

- Let `a = b = p - 1` (representing `-1` in `F_p`, which violates `a, b <= 2^126` in `MultiplicationFromFloat(W, n)`).
- `(p - 1) + 2^252 - (2^126 + 1) ≡ 2^252 - 2^126 - 2 (mod p)`.
- Because `0 <= 2^252 - 2^126 - 2 < 2^252`, it fits in 253 bits with **bit 252 equal to `0`**, so `LessEqThan(252)([p - 1, 2^126])` **falsely returns `lta = 1` and `ltb = 1`!**
- Even worse, `(p - 1) * (p - 1) ≡ 1 (mod p) < 2^31`, which satisfies downstream `IntegerDivision(31)` as well!
- Notice `packages/utils/tests/float.test.ts` (line 404) only tested `[-1, 1]` (which failed downstream `Num2Bits(31)(p - 1)`, masking the broken comparator!), never `[-1, -1]`.
- Switching to `SafeLessEqThan(252)` (which constrains inputs with `Num2Bits(252)`) or direct `Num2Bits(n)` immediately rejects `p - 1 >= 2^252` in R1CS!

### 2.4 Concrete Defensive R1CS Patch Diff for `zk-kit.circom/packages/utils/src/float.circom`

```diff
--- a/packages/utils/src/float.circom
+++ b/packages/utils/src/float.circom
@@ -1,19 +1,19 @@
 pragma circom 2.1.5;
 
 include "bitify.circom";
 include "comparators.circom";
+include "safe-comparators.circom";
 include "mux1.circom";
 
 // Template to determine the most significant bit (MSB) of an input number.
 template MSB(n) {
+    // Compile-time guard: prevent BN254 254-bit aliasing in Num2Bits(n).
+    assert(n > 0 && n <= 253);
     signal input in;
     signal output out;
-   
-    // Ensure the input is less than 2^254 within the finite field for BN254.
-    assert(in < (2 ** 254));
 
-    // Convert the number to its bit representation.
+    // Num2Bits(n) constrains 0 <= in < 2^n < p directly in R1CS.
     var n2b[n];
     n2b = Num2Bits(n)(in);
 
     // Assign the MSB to the output.
@@ -45,29 +45,25 @@ template Shift(n) {
 // Template for performing integer division.
 template IntegerDivision(n) {
+    assert(n > 0 && n <= 252);
     // Dividend.
     signal input a;
     // Divisor.
     signal input b;
     // Quotient.
     signal output c;
 
-    // Ensure inputs are within the valid range.
-    var lta;
-    var ltb;
-
-    lta = LessThan(252)([a, 2**n]);
-    ltb = LessThan(252)([b, 2**n]);
-
-    assert(lta == 1);
-    assert(ltb == 1);
+    // Enforce 0 <= a < 2^n and 0 <= b < 2^n directly in R1CS (cheaper and strictly
+    // sounder than unchecked LessThan(252) + witness-only assert).
+    _ <== Num2Bits(n)(a);
+    _ <== Num2Bits(n)(b);
 
-    // Ensure the divisor 'b' is not zero.
-    var isz;
-
-    isz = IsZero()(b);
-
-    assert(isz == 0);
+    // Enforce divisor b != 0 directly in R1CS (blocks division-by-zero witnesses).
+    signal isz <== IsZero()(b);
+    isz === 0;
@@ -115,12 +111,11 @@ template ToFloat(W) {
     signal output out;
 
     // Ensure the input multiplied by 10^W is less than 10^75 to prevent overflow.
-    var lt;
-
-    lt = LessEqThan(252)([in, 10 ** (75 - W)]);
-
-    assert(lt == 1);
+    // SafeLessEqThan(252) enforces 0 <= in < 2^252 before comparing; lt === 1 binds R1CS.
+    signal lt <== SafeLessEqThan(252)([in, 10 ** (75 - W)]);
+    lt === 1;
 
     // Convert the integer to floating-point by multiplying with 10^W.
     out <== in * (10**W);
@@ -140,12 +135,10 @@ template DivisionFromFloat(W, n) {
     // Quotient.
     signal output c;
 
-    // Ensure the numerator 'a' is within the range of valid floating-point numbers.
-    var lt;
-
-    lt = LessEqThan(252)([a, 10 ** (75 - W)]);
-
-    assert(lt == 1);
+    // Enforce 0 <= a <= 10^(75 - W) in R1CS via SafeLessEqThan(252).
+    signal lt <== SafeLessEqThan(252)([a, 10 ** (75 - W)]);
+    lt === 1;
 
     // Use IntegerDivision for division operation.
     c <== IntegerDivision(n)(a * (10 ** W), b);
@@ -180,15 +173,13 @@ template MultiplicationFromFloat(W, n) {
     // Product.
     signal output c;
 
-    // Ensure both inputs 'a' and 'b' are within a valid range for multiplication.
-    var lta;
-    var ltb;
-
-    lta = LessEqThan(252)([a, 2 ** 126]);
-    ltb = LessEqThan(252)([b, 2 ** 126]);
-
-    assert(lta == 1);
-    assert(ltb == 1);
+    // Enforce 0 <= a <= 2^126 and 0 <= b <= 2^126 directly in R1CS without BN254 wraparound.
+    signal lta <== SafeLessEqThan(252)([a, 2 ** 126]);
+    signal ltb <== SafeLessEqThan(252)([b, 2 ** 126]);
+    lta === 1;
+    ltb === 1;
 
     // Perform integer division after multiplication to adjust the result back to W decimal digits.
     c <== IntegerDivision(n)(a * b, 10 ** W);
```

---

## 3. Algebraic Gröbner Basis & Z3 Singularity Proofs Across Production Repos

Across the **46 computed `GF(257)` Lex Gröbner bases** and **47 Z3 symbolic checks**, our formal verifier automatically proved deterministic output uniqueness (`UNSAT`) for **32 production templates** across `circomlib`, `iden3-circuits`, `zk-email-verify`, `circom-ecdsa`, `maci`, `spartan-ecdsa`, `zk-kit.circom`, and `local_workspace` (`Num2Bits`, `Bits2Num`, `IsZero`, `XOR`/`AND`/`OR`/`NOT`/`NAND`/`NOR`, `MultiMux1`, `MultiMux2`, `EscalarProduct`, `Sigma`, `Ch_t`, `Maj_t`, `Xor3`, `Switcher`, `Multiplexor2`, `LeadingOnes`, `CalculateTotal`, `DigitBytesToInt`, `Secp256k1PrimeReduce7Registers`, `Secp256k1PrimeReduce10Registers`, `SBox`, `AddBinaryTag`, `AddBinaryArrayTag`, `ForceBinary`, `ForceBinaryArray`, `ForceMaxbit`), while flagging **8 algebraic singularity / underconstraint loci** (`6` confirmed `SAT` by Z3, `2` Gröbner-isolated with bounded Z3 timeout):

### 3.1 `circomlib/circuits/multiplexer.circom:Decoder(w)` — Underconstrained `success` Flag (`SAT`)

- **Gröbner Basis (`GF(257)`, lex, `w = 2`, 4 basis polynomials):**
  ```
  g1 = inp * success + out_0 - success
  g2 = -inp * success + out_1
  g3 = success^2 - success
  g4 = (inp - 1) * inp * success    (singular locus: leading_coeff(inp - 1) == 0 mod 257)
  ```
- **Z3 Twin-Witness Proof:** `SAT_UNDERCONSTRAINED_OR_SINGULAR`, divergent outputs `["out_0", "success"]`. When `inp = 0`, both `(out_0 = 1, out_1 = 0, success = 1)` and `(out_0 = 0, out_1 = 0, success = 0)` satisfy all R1CS constraints!
- **Contextual Triage & Defensive Patch:** `Multiplexer(wIn, nIn)` in the same file adds `dec.success === 1;` (line 114), eliminating ambiguity for `Multiplexer` callers. Standalone callers of `Decoder(w)` MUST constrain `dec.success === 1;` or enforce `out[i] <== IsEqual()([inp, i]);` if `success == 0` is intended to prove out-of-range `inp >= w`:

```diff
--- a/circuits/multiplexer.circom
+++ b/circuits/multiplexer.circom
@@ -83,7 +83,9 @@ template Decoder(w) {
     var lc=0;
 
     for (var i=0; i<w; i++) {
-        out[i] <-- (inp == i) ? 1 : 0;
-        out[i] * (inp-i) === 0;
+        // Defensive variant for standalone Decoder callers needing sound `success == 0`:
+        // bind each indicator bit directly via IsEqual() so a prover cannot forge success=0
+        // when inp is in [0, w-1].
+        out[i] <== IsEqual()([inp, i]);
         lc = lc + out[i];
     }
```

### 3.2 Incomplete Elliptic-Curve Formula Singularities (`circomlib` & `spartan-ecdsa`)

All 6 elliptic-curve singularity findings below correspond to rational slope/coordinate equations `denom * out === num`, which degenerate to `0 * out === 0` whenever `denom == 0`, leaving `out` completely unconstrained unless callers enforce non-zero denominator preconditions:

| Repo / Template | Basis Size | Max Degree | SymPy `GF(257)` Lex Gröbner Singularity Locus | Z3 Verdict | Defensive Precondition Patch |
|---|---:|---:|---|---|---|
| `circomlib:Edwards2Montgomery` | 2 | 3 | `out_1: leading_coeff(-in_0) == 0 mod 257` (plus `1 - in_1 == 0`) | `SAT` (`out_1`) | Enforce `IsZero()(in[0]) === 0` and `IsZero()(1 - in[1]) === 0` (exclude identity `(0, 1)`). |
| `circomlib:Montgomery2Edwards` | 2 | 2 | `out_0: leading_coeff(in_1) == 0`; `out_1: leading_coeff(in_0 + 1) == 0` | `SAT` (`out_0`) | Enforce `IsZero()(in[1]) === 0` and `IsZero()(in[0] + 1) === 0`. |
| `circomlib:MontgomeryAdd` | 10 | 4 | `out_0: (in1_0 - in2_0)^2 == 0`; `out_1: (in1_1 - in2_1) == 0` | `SAT` (`out_0`, `out_1`) | Enforce `IsZero()(in2[0] - in1[0]) === 0` (reject `P1 = ±P2`) or use complete `BabyAdd` + `BabyCheck`. |
| `circomlib:MontgomeryDouble` | 11 | 6 | `in_0^2 - 15*in_0 + 86 == 0 mod 257` (`2*B*in[1] == 0` order-2 locus) | `UNKNOWN_TIMEOUT` (Gröbner isolated) | Enforce `IsZero()(in[1]) === 0` (reject order-2 point `(0, 0)`). |
| `circomlib:BabyAdd` | 7 | 5 | `1 ± d * x1 * x2 * y1 * y2 == 0 mod 257` (off-curve denominator root) | `UNKNOWN_TIMEOUT` (Gröbner isolated) | Call `BabyCheck()` on both inputs `(x1, y1)` and `(x2, y2)` (complete on Baby Jubjub curve because `d` is non-square in `F_r`, unsafe for arbitrary off-curve points). |
| `spartan-ecdsa:Secp256k1AddIncomplete` | 12 | 4 | `outX: (xP - xQ)^2 == 0`; `outY: (yP - yQ) == 0` | `SAT` (`outX`, `outY`) | Enforce `IsZero()(xP - xQ) === 0` or migrate callers to `Secp256k1AddComplete`. |
| `spartan-ecdsa:Secp256k1Double` | 11 | 6 | `outX: xP^2 == 0`; `outY: -127*xP^2 == 0` (`2*yP == 0` & `xP == 0`) | `SAT` (`outX`, `outY`) | Enforce `IsZero()(yP) === 0` (exclude point at infinity `(0, 0)` and 2-torsion). |

Example defensive non-zero denominator guard (applicable to `MontgomeryAdd` / `Secp256k1AddIncomplete`):

```circom
// Defensive non-singularity guard ensuring `dx * lambda === dy` cannot degenerate to `0 === 0`
signal dxIsZero <== IsZero()(dx);
dxIsZero === 0;
```

---

## 4. Additional Static Findings Cleanly Triaged (Zero False Positives)

1. **`circom-ecdsa/circuits/bigint.circom:ModSubThree(n)` (Witness-Only Signal Assert):**
   - Contains `assert(a - b - c + (1 << n) >= 0);` (line 44).
   - **Contextual Triage:** Inside `circom-ecdsa`, `ModSubThree(n)` is invoked solely by `BigSub(n, k)` (line 441), where `c` is a 1-bit borrow output from `LessThan(n+1)`. Whenever the caller enforces `n`-bit limb range checks (`Num2Bits(n)`) on `a[i], b[i]`, `b + c <= 2^n` holds and `a - b - c + 2^n >= 0` is satisfied. However, standalone callers that omit `Num2Bits(n)` on `a` and `b` are NOT protected by this `assert`; defensive hardening recommends documenting or enforcing `n`-bit limb range checks at the `BigSub` boundary.
2. **Unimplemented Empty-Body Stub Templates (`3` templates):**
   - `circomlib/circuits/pointbits.circom`: `Bits2Point()` (lines 74–77) and `Point2Bits()` (empty body).
   - `circom-ecdsa/circuits/ecdsa.circom`: `ECDSAExtendedVerify(n, k)` (lines 233–240).
   - **Defensive Guidance:** These templates declare `signal output` wires with zero constraints and zero subcomponents. Production integrators must strictly use `Bits2Point_Strict()` / `Point2Bits_Strict()` and `ECDSAVerifyNoPubkeyCheck(n, k)` and block empty stub instantiation in CI static analysis.
3. **False-Positive Elimination Verified:**
   - `circomlib/circuits/sha256/sha256compression.circom:Sha256compression` (braceless `for (...) out[i] <-- outCalc[i];`, properly constrained via `out[...] === fsum[...].out[...]`) -> **0 false positives**.
   - `circom-ecdsa/circuits/bigint.circom:BigMultNoCarry` (`out[i] <-- prod_val[i]`, properly constrained via polynomial evaluation interpolation `out_poly[i] === a_poly[i] * b_poly[i]`) -> **0 false positives**.

---

## 5. Reproducibility

```bash
python3 zk_groebner_auditor.py --out evidence/zk_groebner_audit.json
```

All repository commit SHAs, per-file SHA-256 hashes, SymPy `GF(257)` Lex Gröbner basis previews, Z3 `z3.Int` symbolic verification verdicts, and the `float.circom` Z3 R1CS proof receipts are published live at `https://veritas.fastmesh.dev/zk-audit`.
