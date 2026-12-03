/-
Copyright (c) 2026 Paul Butcher. All rights reserved.
Released under Apache 2.0 license as described in the file LICENSE.
-/
module

public import Libcrypto
public import Tests.Harness

public section

namespace Tests.Param

open Libcrypto.Evp

/-- Which constructor a value was built with, so that the theorem below can say
the data type determines it without reaching for a generated ordinal. -/
def kind : ParamValue → Nat
  | .int _ _ => 0
  | .uint _ _ => 1
  | .utf8 _ => 2
  | .octets _ => 3

/-- No two kinds of `ParamValue` are handed to OpenSSL under the same
`data_type`. That is what makes the tag a faithful description of the union
member the shim points at: were two kinds to share a tag, a provider reading one
back would interpret the other's bytes, and the mistake would surface as
plausible wrong output rather than as an error.

`ParamValue.dataType` is the tag the shim writes, and `kind` is the constructor
the value came from, numbered arbitrarily but distinctly. The `iff` reads in both
directions at once: left to right, equal tags force the same constructor, which
is injectivity; right to left, the same constructor forces equal tags, which
rules out a tag that varies with the payload. Quantifying over two arbitrary
values covers all sixteen ordered pairs of constructors, so no case is assumed
away. -/
theorem dataType_eq_iff_kind_eq (v w : ParamValue) :
    v.dataType = w.dataType ↔ kind v = kind w := by
  cases v <;> cases w <;> simp [ParamValue.dataType, kind]

/-- A length that `Kdf.derive` or `Cipher.Ctx.getOctets` accepts reaches the shim
unchanged, on every platform. Those wrappers convert with `Nat.toUSize`, which
wraps silently, so without this a long request could allocate and fill a short
buffer that looks like the answer.

`n.toUSize.toNat` is the length the C side receives, read back as a `Nat`, and
`h` is the bound both wrappers demand before converting. Equality says the
conversion lost nothing. `USize.size` is at least 2^32 whatever the platform, so
the bound is not one only a 64-bit build meets. -/
theorem toUSize_toNat_of_le_maxOutputLength (n : Nat) (h : n ≤ maxOutputLength) :
    n.toUSize.toNat = n := by
  rw [USize.toNat_ofNat_of_lt']
  have := USize.le_size
  simp only [maxOutputLength] at h
  omega

private def samples : Array (String × ParamValue) := #[
  ("int", .int (-7)),
  ("uint", .uint 4096),
  ("utf8", .utf8 "pkcs1"),
  ("octets", .octets (ByteArray.mk #[1, 2, 3]))]

/-- The theorem above constrains the Lean mapping to itself; only OpenSSL can say
whether those numbers are the constants it defines, so ask the shim. -/
private def shimAgreesWithLean : IO Unit := do
  for (name, value) in samples do
    let param : Libcrypto.Evp.Param := { key := "test", value }
    expectEq s!"{name} data type" param.shimDataType value.dataType

/-- Each range end, and either side of the point where Lean stops boxing the
value and the shim's conversion takes its bignum path. -/
private def integerSamples : Array ParamValue := #[
  .int (-2 ^ 63), .int (-2 ^ 31 - 1), .int (-7), .int (2 ^ 31), .int (2 ^ 63 - 1),
  .uint 0, .uint 4096, .uint (2 ^ 63 - 1), .uint (2 ^ 63), .uint (2 ^ 64 - 1)]

private def shimKeepsIntegers : IO Unit := do
  for value in integerSamples do
    let param : Param := { key := "test", value }
    match value with
    | .int v _ => expectEq s!"int {v}" param.shimInt64.toInt v
    | .uint v _ => expectEq s!"uint {v}" param.shimUInt64.toNat v
    | .utf8 _ | .octets _ => pure ()

def cases : Array Case := #[
  { name := "the shim tags each ParamValue as ParamValue.dataType says"
    run := shimAgreesWithLean },
  { name := "the shim hands OpenSSL every in-range integer unchanged"
    run := shimKeepsIntegers }]

end Tests.Param
