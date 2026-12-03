/-
Copyright (c) 2026 Paul Butcher. All rights reserved.
Released under Apache 2.0 license as described in the file LICENSE.
-/
module

public section

namespace Libcrypto.Evp

/-- The value side of an `OSSL_PARAM`. Integers are handed to OpenSSL at 64 bits
and narrowed by its own width conversion, so a parameter the provider declares as
`size_t` or `unsigned int` takes a `uint` here. The bounds are proofs rather than
fixed-width types because a conversion to `UInt64` wraps silently, and a wrapped
iteration count gives a weaker key rather than an error. -/
inductive ParamValue where
  | int (v : Int) (h : -2 ^ 63 ≤ v ∧ v < 2 ^ 63 := by decide)
  | uint (v : Nat) (h : v < 2 ^ 64 := by decide)
  | utf8 (v : String)
  | octets (v : ByteArray)

instance : Inhabited ParamValue := ⟨.int 0⟩

/-- One entry of the `OSSL_PARAM` array a fetch or an init is parameterised by. -/
structure Param where
  key : String
  value : ParamValue
  deriving Inhabited

/-- The `data_type` the shim tags each constructor with, from `openssl/core.h`.
Stated in Lean so it can be reasoned about; `Param.shimDataType` reports what the
shim really builds, which is what makes this worth stating separately. -/
@[expose] def ParamValue.dataType : ParamValue → UInt32
  | .int _ _ => 1
  | .uint _ _ => 2
  | .utf8 _ => 4
  | .octets _ => 5

/-- The `data_type` of the `OSSL_PARAM` the shim constructs for this parameter. -/
@[extern "lc_param_data_type"]
opaque Param.shimDataType (p : @& Param) : UInt32

/-- The integer the shim hands OpenSSL for an `int` parameter, and 0 for any
other. -/
@[extern "lc_param_int64"]
opaque Param.shimInt64 (p : @& Param) : Int64

/-- The integer the shim hands OpenSSL for a `uint` parameter, and 0 for any
other. -/
@[extern "lc_param_uint64"]
opaque Param.shimUInt64 (p : @& Param) : UInt64

/-- The most `Kdf.derive` or `Cipher.Ctx.getOctets` will allocate. Far above any
real key or tag, and low enough to fit a `USize` on every platform. -/
@[expose] def maxOutputLength : Nat := 2 ^ 31 - 1

end Libcrypto.Evp
