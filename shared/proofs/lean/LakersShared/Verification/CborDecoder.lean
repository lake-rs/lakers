module
public import Aeneas
public import CoreModels
public import LakersShared.Extraction.Types
public import LakersShared.Extraction.Funs
public import LakersShared.Extraction.Specs
public import LakersShared.Verification.Buffer
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open Std.Do
set_option linter.dupNamespace false
set_option linter.hashCommand false
set_option linter.unusedVariables false
set_option linter.style.whitespace false
set_option linter.style.setOption false
set_option linter.style.longLine false
set_option linter.internalConstructors false

/- You can set the `maxHeartbeats` value with the `-max-heartbeats` CLI option -/
set_option maxHeartbeats 1000000

/- You can set the `maxRecDepth` value with the `-max-recdepth` CLI option -/
set_option maxRecDepth 2048

/- You can remove the following line by using the CLI option `-all-computable`: -/
noncomputable section

namespace lakers_shared

-- START(SPECS TO HELP PROVE)

-- hax generates every post as a pattern match on a pair, and that match gets stuck during proofs.
-- Each post_eq rewrites one post into a plain projection invariant p.2, which simplifies without trouble.
theorem cbor_decoder.CBORDecoder.u8.post_eq (s : cbor_decoder.CBORDecoder)
    (p : core.result.Result Std.U8 cbor_decoder.CBORError × cbor_decoder.CBORDecoder) :
    cbor_decoder.CBORDecoder.u8.post s p = cbor_decoder.CBORDecoder.invariant p.2 := by
  cases p; rfl

theorem cbor_decoder.CBORDecoder.i8.post_eq (s : cbor_decoder.CBORDecoder)
    (p : core.result.Result Std.I8 cbor_decoder.CBORError × cbor_decoder.CBORDecoder) :
    cbor_decoder.CBORDecoder.i8.post s p = cbor_decoder.CBORDecoder.invariant p.2 := by
  cases p; rfl

theorem cbor_decoder.CBORDecoder.i32_limited.post_eq (s : cbor_decoder.CBORDecoder)
    (p : core.result.Result Std.I32 cbor_decoder.CBORError × cbor_decoder.CBORDecoder) :
    cbor_decoder.CBORDecoder.i32_limited.post s p = cbor_decoder.CBORDecoder.invariant p.2 := by
  cases p; rfl

theorem cbor_decoder.CBORDecoder.read_major_argument16.post_eq (s : cbor_decoder.CBORDecoder)
    (p : core.result.Result (Std.U8 × Std.U16) cbor_decoder.CBORError × cbor_decoder.CBORDecoder) :
    cbor_decoder.CBORDecoder.read_major_argument16.post s p = cbor_decoder.CBORDecoder.invariant p.2 := by
  cases p; rfl

theorem cbor_decoder.CBORDecoder.int_raw.post_eq (s : cbor_decoder.CBORDecoder)
    (p : core.result.Result Std.U8 cbor_decoder.CBORError × cbor_decoder.CBORDecoder) :
    cbor_decoder.CBORDecoder.int_raw.post s p = cbor_decoder.CBORDecoder.invariant p.2 := by
  cases p; rfl

theorem cbor_decoder.CBORDecoder.str.post_eq (s : cbor_decoder.CBORDecoder)
    (p : core.result.Result (Slice Std.U8) cbor_decoder.CBORError × cbor_decoder.CBORDecoder) :
    cbor_decoder.CBORDecoder.str.post s p = cbor_decoder.CBORDecoder.invariant p.2 := by
  cases p; rfl

theorem cbor_decoder.CBORDecoder.bytes.post_eq (s : cbor_decoder.CBORDecoder)
    (p : core.result.Result (Slice Std.U8) cbor_decoder.CBORError × cbor_decoder.CBORDecoder) :
    cbor_decoder.CBORDecoder.bytes.post s p = cbor_decoder.CBORDecoder.invariant p.2 := by
  cases p; rfl

theorem cbor_decoder.CBORDecoder.bytes_sized.post_eq (s : cbor_decoder.CBORDecoder) (e : Std.Usize)
    (p : core.result.Result (Slice Std.U8) cbor_decoder.CBORError × cbor_decoder.CBORDecoder) :
    cbor_decoder.CBORDecoder.bytes_sized.post s e p = cbor_decoder.CBORDecoder.invariant p.2 := by
  cases p; rfl

theorem cbor_decoder.CBORDecoder.array.post_eq (s : cbor_decoder.CBORDecoder)
    (p : core.result.Result Std.Usize cbor_decoder.CBORError × cbor_decoder.CBORDecoder) :
    cbor_decoder.CBORDecoder.array.post s p = cbor_decoder.CBORDecoder.invariant p.2 := by
  cases p; rfl

theorem cbor_decoder.CBORDecoder.map.post_eq (s : cbor_decoder.CBORDecoder)
    (p : core.result.Result Std.Usize cbor_decoder.CBORError × cbor_decoder.CBORDecoder) :
    cbor_decoder.CBORDecoder.map.post s p = cbor_decoder.CBORDecoder.invariant p.2 := by
  cases p; rfl

theorem cbor_decoder.CBORDecoder.as_usize.post_eq (s : cbor_decoder.CBORDecoder) (b : Std.U8)
    (p : core.result.Result Std.Usize cbor_decoder.CBORError × cbor_decoder.CBORDecoder) :
    cbor_decoder.CBORDecoder.as_usize.post s b p = cbor_decoder.CBORDecoder.invariant p.2 := by
  cases p; rfl

theorem cbor_decoder.CBORDecoder.any_as_encoded.post_eq (s : cbor_decoder.CBORDecoder)
    (p : core.result.Result (Slice Std.U8) cbor_decoder.CBORError × cbor_decoder.CBORDecoder) :
    cbor_decoder.CBORDecoder.any_as_encoded.post s p = cbor_decoder.CBORDecoder.invariant p.2 := by
  cases p; rfl

theorem u8_and_31_le (x : Std.U8) : (x &&& 31#u8).val ≤ 31 := by
  rw [UScalar.val_and]; exact Nat.and_le_right

theorem u8_and_31_cases (x : Std.U8) :
    x &&& 31#u8 = 0#u8 ∨
    x &&& 31#u8 = 1#u8 ∨
    x &&& 31#u8 = 2#u8 ∨
    x &&& 31#u8 = 3#u8 ∨
    x &&& 31#u8 = 4#u8 ∨
    x &&& 31#u8 = 5#u8 ∨
    x &&& 31#u8 = 6#u8 ∨
    x &&& 31#u8 = 7#u8 ∨
    x &&& 31#u8 = 8#u8 ∨
    x &&& 31#u8 = 9#u8 ∨
    x &&& 31#u8 = 10#u8 ∨
    x &&& 31#u8 = 11#u8 ∨
    x &&& 31#u8 = 12#u8 ∨
    x &&& 31#u8 = 13#u8 ∨
    x &&& 31#u8 = 14#u8 ∨
    x &&& 31#u8 = 15#u8 ∨
    x &&& 31#u8 = 16#u8 ∨
    x &&& 31#u8 = 17#u8 ∨
    x &&& 31#u8 = 18#u8 ∨
    x &&& 31#u8 = 19#u8 ∨
    x &&& 31#u8 = 20#u8 ∨
    x &&& 31#u8 = 21#u8 ∨
    x &&& 31#u8 = 22#u8 ∨
    x &&& 31#u8 = 23#u8 ∨
    x &&& 31#u8 = 24#u8 ∨
    x &&& 31#u8 = 25#u8 ∨
    x &&& 31#u8 = 26#u8 ∨
    x &&& 31#u8 = 27#u8 ∨
    x &&& 31#u8 = 28#u8 ∨
    x &&& 31#u8 = 29#u8 ∨
    x &&& 31#u8 = 30#u8 ∨
    x &&& 31#u8 = 31#u8 := by
  have h := u8_and_31_le x
  simp only [UScalar.eq_equiv] at *
  simp only [UScalar.ofNatCore_val_eq] at *
  omega

-- `info_of` masks to 5 bits, so its 32 match arms cover every value
theorem u8_and_31_absurd (x y : Std.U8) (hy : x &&& 31#u8 = y)
    (h0 : y = 0#u8 → False)
    (h1 : y = 1#u8 → False)
    (h2 : y = 2#u8 → False)
    (h3 : y = 3#u8 → False)
    (h4 : y = 4#u8 → False)
    (h5 : y = 5#u8 → False)
    (h6 : y = 6#u8 → False)
    (h7 : y = 7#u8 → False)
    (h8 : y = 8#u8 → False)
    (h9 : y = 9#u8 → False)
    (h10 : y = 10#u8 → False)
    (h11 : y = 11#u8 → False)
    (h12 : y = 12#u8 → False)
    (h13 : y = 13#u8 → False)
    (h14 : y = 14#u8 → False)
    (h15 : y = 15#u8 → False)
    (h16 : y = 16#u8 → False)
    (h17 : y = 17#u8 → False)
    (h18 : y = 18#u8 → False)
    (h19 : y = 19#u8 → False)
    (h20 : y = 20#u8 → False)
    (h21 : y = 21#u8 → False)
    (h22 : y = 22#u8 → False)
    (h23 : y = 23#u8 → False)
    (h24 : y = 24#u8 → False)
    (h25 : y = 25#u8 → False)
    (h26 : y = 26#u8 → False)
    (h27 : y = 27#u8 → False)
    (h28 : y = 28#u8 → False)
    (h29 : y = 29#u8 → False)
    (h30 : y = 30#u8 → False)
    (h31 : y = 31#u8 → False) : False := by
  subst hy
  rcases u8_and_31_cases x with h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h <;> simp_all

theorem u8_and_224_cases (x : Std.U8) :
    x &&& 224#u8 = 0#u8 ∨ x &&& 224#u8 = 32#u8 ∨ x &&& 224#u8 = 64#u8 ∨ x &&& 224#u8 = 96#u8 ∨
    x &&& 224#u8 = 128#u8 ∨ x &&& 224#u8 = 160#u8 ∨ x &&& 224#u8 = 192#u8 ∨ x &&& 224#u8 = 224#u8 := by
  simp only [UScalar.eq_equiv, UScalar.val_and, UScalar.ofNatCore_val_eq]
  have hx : x.val < 256 := by scalar_tac
  generalize x.val = n at hx ⊢
  revert n
  decide +kernel

-- `type_of` masks to the top 3 bits, so the 8 major types cover every value
theorem u8_major_absurd (m : Std.U8) (hm : m = 0#u8 ∨ m = 32#u8 ∨ m = 64#u8 ∨ m = 96#u8 ∨ m = 128#u8 ∨ m = 160#u8 ∨ m = 192#u8 ∨ m = 224#u8)
    (h0 : m = 0#u8 → False)
    (h32 : m = 32#u8 → False)
    (h64 : m = 64#u8 → False)
    (h96 : m = 96#u8 → False)
    (h128 : m = 128#u8 → False)
    (h160 : m = 160#u8 → False)
    (h192 : m = 192#u8 → False)
    (h224 : m = 224#u8 → False) : False := by
  rcases hm with h | h | h | h | h | h | h | h <;> simp_all

@[spec]
theorem iter_u8_next_spec (it : core.slice.iter.Iter Std.U8) :
  ⦃ ⌜ True ⌝ ⦄ core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next it
  ⦃ ⇓ r => ⌜ r.1 = core.option.Option.None ∨
    (r.2 : Slice Std.U8).val.length < (it : Slice Std.U8).val.length ⌝ ⦄
  := by
  unfold core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next
  hax_mvcgen [rust_primitives.sequence.seq_len]
  all_goals grind

@[spec]
theorem cbor_decoder.CBORDecoder.read.triple (self : cbor_decoder.CBORDecoder)
  (h : self.pos.val ≤ self.buf.val.length) :
  ⦃ ⌜ True ⌝ ⦄ cbor_decoder.CBORDecoder.read self
  ⦃ ⇓ res => ⌜ self.pos.val ≤ res.2.pos.val ∧ res.2.pos.val ≤ res.2.buf.val.length ⌝ ⦄
  := by
  unfold cbor_decoder.CBORDecoder.read
  hax_mvcgen [core.slice.Slice.get, core.Usize.Insts.CoreSliceIndexSliceIndexSliceT.get]
  all_goals grind

@[spec]
theorem cbor_decoder.CBORDecoder.read_slice.triple (self : cbor_decoder.CBORDecoder) (n : Std.Usize)
  (h : self.pos.val ≤ self.buf.val.length) :
  ⦃ ⌜ True ⌝ ⦄ cbor_decoder.CBORDecoder.read_slice self n
  ⦃ ⇓ res => ⌜ self.pos.val ≤ res.2.pos.val ∧ res.2.pos.val ≤ res.2.buf.val.length ∧
    ∀ b, res.1 = core.result.Result.Ok b → b.val.length = n.val ⌝ ⦄
  := by
  have hov := UScalar.overflowing_add_eq self.pos n
  simp only at hov
  unfold cbor_decoder.CBORDecoder.read_slice
  hax_mvcgen [core.slice.Slice.get, core.num.Usize.checked_add, core.num.Usize.overflowing_add,
    core.ops.range.RangeUsize.Insts.CoreSliceIndexSliceIndexSliceSlice.get]
  all_goals grind

@[spec]
theorem cbor_decoder.CBORDecoder.as_usize.triple (self : cbor_decoder.CBORDecoder) (b : Std.U8)
  (h : self.pos.val ≤ self.buf.val.length) :
  ⦃ ⌜ True ⌝ ⦄ cbor_decoder.CBORDecoder.as_usize self b
  ⦃ ⇓ res => ⌜ self.pos.val ≤ res.2.pos.val ∧ res.2.pos.val ≤ res.2.buf.val.length ⌝ ⦄
  := by
  unfold cbor_decoder.CBORDecoder.as_usize
  hax_mvcgen [core.result.Result.Insts.CoreOpsTry_traitTryTResultInfallibleE.branch.eq_def,
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResultInfallibleE.from_residual,
    core.convert.From.Blanket.from, core.ops.range.RangeInclusive.new,
    core.ops.range.RangeInclusive.contains,
    core.ops.range.RangeInclusive.Insts.CoreOpsRangeRangeBounds.start_bound,
    core.ops.range.RangeInclusive.Insts.CoreOpsRangeRangeBounds.end_bound,
    core.ops.range.after_start, core.ops.range.before_end, core.ops.range.bound_le,
    core.U8.Insts.CoreCmpPartialOrdU8, core.mkUPartialOrd, core.num.U16.from_be_bytes,
    core.Usize.Insts.CoreConvertFromU8.from, core.Usize.Insts.CoreConvertFromU16.from]
  all_goals grind [Nat.compare_eq_gt]

@[spec]
theorem cbor_decoder.CBORDecoder.int_raw.triple (self : cbor_decoder.CBORDecoder)
  (h : self.pos.val ≤ self.buf.val.length) :
  ⦃ ⌜ True ⌝ ⦄ cbor_decoder.CBORDecoder.int_raw self
  ⦃ ⇓ res => ⌜ self.pos.val ≤ res.2.pos.val ∧ res.2.pos.val ≤ res.2.buf.val.length ⌝ ⦄
  := by
  unfold cbor_decoder.CBORDecoder.int_raw
  hax_mvcgen [core.result.Result.Insts.CoreOpsTry_traitTryTResultInfallibleE.branch.eq_def,
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResultInfallibleE.from_residual,
    core.convert.From.Blanket.from, core.ops.range.RangeInclusive.new,
    core.ops.range.RangeInclusive.contains,
    core.ops.range.RangeInclusive.Insts.CoreOpsRangeRangeBounds.start_bound,
    core.ops.range.RangeInclusive.Insts.CoreOpsRangeRangeBounds.end_bound,
    core.ops.range.after_start, core.ops.range.before_end, core.ops.range.bound_le,
    core.U8.Insts.CoreCmpPartialOrdU8, core.mkUPartialOrd]

@[spec]
theorem cbor_decoder.CBORDecoder.bytes.triple (self : cbor_decoder.CBORDecoder)
  (h : self.pos.val ≤ self.buf.val.length) :
  ⦃ ⌜ True ⌝ ⦄ cbor_decoder.CBORDecoder.bytes self
  ⦃ ⇓ res => ⌜ self.pos.val ≤ res.2.pos.val ∧ res.2.pos.val ≤ res.2.buf.val.length ⌝ ⦄
  := by
  unfold cbor_decoder.CBORDecoder.bytes
  hax_mvcgen [core.result.Result.Insts.CoreOpsTry_traitTryTResultInfallibleE.branch.eq_def,
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResultInfallibleE.from_residual,
    core.convert.From.Blanket.from, cbor_decoder.CBORDecoder.info_of,
    cbor_decoder.CBORDecoder.type_of]
  all_goals grind

@[spec]
theorem cbor_decoder.CBORDecoder.read_major_argument16.triple (self : cbor_decoder.CBORDecoder)
  (h : self.pos.val ≤ self.buf.val.length) :
  ⦃ ⌜ True ⌝ ⦄ cbor_decoder.CBORDecoder.read_major_argument16 self
  ⦃ ⇓ res => ⌜ self.pos.val ≤ res.2.pos.val ∧ res.2.pos.val ≤ res.2.buf.val.length ∧
    ∀ m a, res.1 = core.result.Result.Ok (m, a) → ∃ x : Std.U8, m = x &&& 224#u8 ⌝ ⦄
  := by
  unfold cbor_decoder.CBORDecoder.read_major_argument16
  hax_mvcgen [core.result.Result.Insts.CoreOpsTry_traitTryTResultInfallibleE.branch.eq_def,
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResultInfallibleE.from_residual,
    core.convert.From.Blanket.from, cbor_decoder.CBORDecoder.info_of,
    cbor_decoder.CBORDecoder.type_of, core.num.U16.from_be_bytes, core.convert.Into.Blanket.into,
    core.U16.Insts.CoreConvertFromU8.from]
  all_goals first | grind | (exfalso; apply u8_and_31_absurd <;> assumption)

@[spec]
theorem cbor_decoder.CBORDecoder.any_as_encoded_loop.triple (iter : core.slice.iter.Iter Std.U8) (self : cbor_decoder.CBORDecoder)
  (rem : Std.U16) (start : Std.Usize)
  (h1 : start.val ≤ self.pos.val) (h2 : self.pos.val ≤ self.buf.val.length) :
  ⦃ ⌜ True ⌝ ⦄ cbor_decoder.CBORDecoder.any_as_encoded_loop iter self rem start
  ⦃ ⇓ res => ⌜ res.2.pos.val ≤ res.2.buf.val.length ⌝ ⦄
  := by
  unfold cbor_decoder.CBORDecoder.any_as_encoded_loop
  apply loop_spec
    (inv := fun (p : core.slice.iter.Iter Std.U8 × cbor_decoder.CBORDecoder × Std.U16) =>
      start.val ≤ p.2.1.pos.val ∧ p.2.1.pos.val ≤ p.2.1.buf.val.length)
    (rel := (· < ·)) (termination := fun p => (p.1 : Slice Std.U8).val.length)
    (hwf := wellFounded_lt)
  · exact ⟨h1, h2⟩
  · intro x hx
    obtain ⟨it, d, r⟩ := x
    unfold cbor_decoder.CBORDecoder.any_as_encoded_loop.body
    hax_mvcgen [cbor_decoder.CBORDecoder.position,
      core.result.Result.Insts.CoreOpsTry_traitTryTResultInfallibleE.branch.eq_def,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResultInfallibleE.from_residual,
      core.convert.From.Blanket.from, core.convert.Into.Blanket.into,
      core.Usize.Insts.CoreConvertFromU16.from, core.num.U16.checked_add,
      core.num.U16.overflowing_add, core.num.U16.checked_mul, core.num.U16.overflowing_mul,
      core.option.Option.ok_or, core.option.Option.and_then,
      cbor_decoder.CBORDecoder.any_as_encoded.closure.Insts.CoreOpsFunctionFnOnceTupleU16OptionU16.call_once,
      core.Slice.Insts.CoreOpsIndexIndex.index,
      core.ops.range.RangeUsize.Insts.CoreSliceIndexSliceIndexSliceSlice.index,
      core.ops.range.RangeUsize.Insts.CoreSliceIndexSliceIndexSliceSlice.get]
    all_goals first | grind | (exfalso; apply u8_major_absurd <;> grind [u8_and_224_cases])

-- `position` and `iter` are both `ok` of a field, so the wrapper is the loop on `self.buf`
theorem cbor_decoder.CBORDecoder.any_as_encoded.eq_loop (self : cbor_decoder.CBORDecoder) :
    cbor_decoder.CBORDecoder.any_as_encoded self =
    cbor_decoder.CBORDecoder.any_as_encoded_loop self.buf self 1#u16 self.pos := by
  simp [cbor_decoder.CBORDecoder.any_as_encoded, cbor_decoder.CBORDecoder.position,
    core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice]
  exact bind_tc_ok _ _

theorem cbor_decoder.CBORDecoder.invariant.holds_iff (d : cbor_decoder.CBORDecoder) :
    (cbor_decoder.CBORDecoder.invariant d).holds ↔ d.pos.val ≤ d.buf.val.length := by
  simp [RustM.holds, Triple, WP.wp, PredTrans.apply, cbor_decoder.CBORDecoder.invariant,
    core.slice.Slice.len, rust_primitives.slice.slice_length, Functor.map, RustM.match.ok]
-- END(SPECS TO HELP PROVE)


theorem cbor_decoder.CBORDecoder.invariant.spec.proof
  (self : cbor_decoder.CBORDecoder) :
  cbor_decoder.CBORDecoder.invariant.spec self
  := by
  unfold cbor_decoder.CBORDecoder.invariant.spec cbor_decoder.CBORDecoder.invariant
  hax_mvcgen [core.slice.Slice.len]

theorem cbor_decoder.CBORDecoder.new.spec.proof (bytes : Slice Std.U8) :
  cbor_decoder.CBORDecoder.new.spec bytes
  := by
  unfold cbor_decoder.CBORDecoder.new.spec cbor_decoder.CBORDecoder.new
  hax_mvcgen [cbor_decoder.CBORDecoder.invariant]

theorem cbor_decoder.CBORDecoder.position.spec.proof
  (self : cbor_decoder.CBORDecoder) :
  cbor_decoder.CBORDecoder.position.spec self
  := by
  unfold cbor_decoder.CBORDecoder.position.spec cbor_decoder.CBORDecoder.position
  hax_mvcgen

theorem cbor_decoder.CBORDecoder.finished.spec.proof
  (self : cbor_decoder.CBORDecoder) :
  cbor_decoder.CBORDecoder.finished.spec self
  := by
  unfold cbor_decoder.CBORDecoder.finished.spec cbor_decoder.CBORDecoder.finished
  hax_mvcgen [core.slice.Slice.len]

theorem cbor_decoder.CBORDecoder.ensure_finished.spec.proof
  (self : cbor_decoder.CBORDecoder) :
  cbor_decoder.CBORDecoder.ensure_finished.spec self
  := by
  unfold cbor_decoder.CBORDecoder.ensure_finished.spec cbor_decoder.CBORDecoder.ensure_finished
  hax_mvcgen [cbor_decoder.CBORDecoder.finished, core.slice.Slice.len]

theorem cbor_decoder.CBORDecoder.remaining_buffer.spec.proof
  (self : cbor_decoder.CBORDecoder) :
  cbor_decoder.CBORDecoder.remaining_buffer.spec self
  := by
  unfold cbor_decoder.CBORDecoder.remaining_buffer.spec cbor_decoder.CBORDecoder.remaining_buffer
  hax_mvcgen [core.slice.Slice.get,
    core.ops.range.RangeFromUsize.Insts.CoreSliceIndexSliceIndexSliceSlice.get]
  all_goals grind

theorem cbor_decoder.CBORDecoder.current.spec.proof
  (self : cbor_decoder.CBORDecoder) :
  cbor_decoder.CBORDecoder.current.spec self
  := by
  unfold cbor_decoder.CBORDecoder.current.spec cbor_decoder.CBORDecoder.current
  hax_mvcgen [core.slice.Slice.get, core.Usize.Insts.CoreSliceIndexSliceIndexSliceT.get]
  all_goals grind

theorem cbor_decoder.CBORDecoder.type_of.spec.proof (b : Std.U8) :
  cbor_decoder.CBORDecoder.type_of.spec b
  := by
  unfold cbor_decoder.CBORDecoder.type_of.spec cbor_decoder.CBORDecoder.type_of
  hax_mvcgen

theorem cbor_decoder.CBORDecoder.info_of.spec.proof (b : Std.U8) :
  cbor_decoder.CBORDecoder.info_of.spec b
  := by
  unfold cbor_decoder.CBORDecoder.info_of.spec cbor_decoder.CBORDecoder.info_of
  hax_mvcgen

theorem cbor_decoder.CBORDecoder.is_u8.spec.proof (byte : Std.U8) :
  cbor_decoder.CBORDecoder.is_u8.spec byte
  := by
  unfold cbor_decoder.CBORDecoder.is_u8.spec cbor_decoder.CBORDecoder.is_u8
  hax_mvcgen

theorem cbor_decoder.CBORDecoder.is_i8.spec.proof (byte : Std.U8) :
  cbor_decoder.CBORDecoder.is_i8.spec byte
  := by
  unfold cbor_decoder.CBORDecoder.is_i8.spec cbor_decoder.CBORDecoder.is_i8
  hax_mvcgen

theorem cbor_decoder.CBORDecoder.read.spec.proof
  (self : cbor_decoder.CBORDecoder) : cbor_decoder.CBORDecoder.read.spec self
  := by
  unfold cbor_decoder.CBORDecoder.read.spec cbor_decoder.CBORDecoder.read
  hax_mvcgen [cbor_decoder.CBORDecoder.invariant, core.slice.Slice.len, core.slice.Slice.get,
    core.Usize.Insts.CoreSliceIndexSliceIndexSliceT.get]
  all_goals grind

theorem cbor_decoder.CBORDecoder.read_slice.spec.proof
  (self : cbor_decoder.CBORDecoder) (n : Std.Usize) :
  cbor_decoder.CBORDecoder.read_slice.spec self n
  := by
  unfold cbor_decoder.CBORDecoder.read_slice.spec cbor_decoder.CBORDecoder.read_slice
  hax_mvcgen [cbor_decoder.CBORDecoder.invariant, core.slice.Slice.len, core.slice.Slice.get,
    core.num.Usize.checked_add, core.num.Usize.overflowing_add,
    core.ops.range.RangeUsize.Insts.CoreSliceIndexSliceIndexSliceSlice.get]
  all_goals grind

theorem cbor_decoder.CBORDecoder.u8.spec.proof
  (self : cbor_decoder.CBORDecoder) :
  cbor_decoder.CBORDecoder.u8.spec self
  := by
  unfold cbor_decoder.CBORDecoder.u8.spec cbor_decoder.CBORDecoder.u8
  simp only [cbor_decoder.CBORDecoder.u8.post_eq]
  hax_mvcgen [cbor_decoder.CBORDecoder.invariant, core.slice.Slice.len,
    core.result.Result.Insts.CoreOpsTry_traitTryTResultInfallibleE.branch.eq_def,
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResultInfallibleE.from_residual,
    core.convert.From.Blanket.from, core.ops.range.RangeInclusive.new,
    core.ops.range.RangeInclusive.contains,
    core.ops.range.RangeInclusive.Insts.CoreOpsRangeRangeBounds.start_bound,
    core.ops.range.RangeInclusive.Insts.CoreOpsRangeRangeBounds.end_bound,
    core.ops.range.after_start, core.ops.range.before_end, core.ops.range.bound_le,
    core.U8.Insts.CoreCmpPartialOrdU8, core.mkUPartialOrd]
  all_goals grind

theorem cbor_decoder.CBORDecoder.i8.spec.proof
  (self : cbor_decoder.CBORDecoder) :
  cbor_decoder.CBORDecoder.i8.spec self
  := by
  unfold cbor_decoder.CBORDecoder.i8.spec cbor_decoder.CBORDecoder.i8
  simp only [cbor_decoder.CBORDecoder.i8.post_eq]
  hax_mvcgen [cbor_decoder.CBORDecoder.invariant, core.slice.Slice.len,
    core.result.Result.Insts.CoreOpsTry_traitTryTResultInfallibleE.branch.eq_def,
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResultInfallibleE.from_residual,
    core.convert.From.Blanket.from, core.ops.range.RangeInclusive.new,
    core.ops.range.RangeInclusive.contains,
    core.ops.range.RangeInclusive.Insts.CoreOpsRangeRangeBounds.start_bound,
    core.ops.range.RangeInclusive.Insts.CoreOpsRangeRangeBounds.end_bound,
    core.ops.range.after_start, core.ops.range.before_end, core.ops.range.bound_le,
    core.U8.Insts.CoreCmpPartialOrdU8, core.mkUPartialOrd]
  all_goals grind [Nat.compare_eq_gt]

theorem cbor_decoder.CBORDecoder.i32_limited.spec.proof
  (self : cbor_decoder.CBORDecoder) :
  cbor_decoder.CBORDecoder.i32_limited.spec self
  := by
  unfold cbor_decoder.CBORDecoder.i32_limited.spec cbor_decoder.CBORDecoder.i32_limited
  simp only [cbor_decoder.CBORDecoder.i32_limited.post_eq]
  hax_mvcgen [cbor_decoder.CBORDecoder.invariant, core.slice.Slice.len,
    core.result.Result.Insts.CoreOpsTry_traitTryTResultInfallibleE.branch.eq_def,
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResultInfallibleE.from_residual,
    core.convert.From.Blanket.from, core.I32.Insts.CoreConvertFromU16.from]
  all_goals grind

theorem cbor_decoder.CBORDecoder.read_major_argument16.spec.proof
  (self : cbor_decoder.CBORDecoder) :
  cbor_decoder.CBORDecoder.read_major_argument16.spec self
  := by
  unfold cbor_decoder.CBORDecoder.read_major_argument16.spec
  simp only [cbor_decoder.CBORDecoder.read_major_argument16.post_eq]
  hax_mvcgen [cbor_decoder.CBORDecoder.invariant, core.slice.Slice.len]
  all_goals grind

theorem cbor_decoder.CBORDecoder.int_raw.spec.proof
  (self : cbor_decoder.CBORDecoder) :
  cbor_decoder.CBORDecoder.int_raw.spec self
  := by
  unfold cbor_decoder.CBORDecoder.int_raw.spec
  simp only [cbor_decoder.CBORDecoder.int_raw.post_eq]
  hax_mvcgen [cbor_decoder.CBORDecoder.invariant, core.slice.Slice.len]
  all_goals grind

theorem cbor_decoder.CBORDecoder.str.spec.proof
  (self : cbor_decoder.CBORDecoder) :
  cbor_decoder.CBORDecoder.str.spec self
  := by
  unfold cbor_decoder.CBORDecoder.str.spec cbor_decoder.CBORDecoder.str
  simp only [cbor_decoder.CBORDecoder.str.post_eq]
  hax_mvcgen [cbor_decoder.CBORDecoder.invariant, core.slice.Slice.len,
    core.result.Result.Insts.CoreOpsTry_traitTryTResultInfallibleE.branch.eq_def,
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResultInfallibleE.from_residual,
    core.convert.From.Blanket.from, cbor_decoder.CBORDecoder.info_of,
    cbor_decoder.CBORDecoder.type_of]
  all_goals grind

theorem cbor_decoder.CBORDecoder.bytes.spec.proof
  (self : cbor_decoder.CBORDecoder) :
  cbor_decoder.CBORDecoder.bytes.spec self
  := by
  unfold cbor_decoder.CBORDecoder.bytes.spec
  simp only [cbor_decoder.CBORDecoder.bytes.post_eq]
  hax_mvcgen [cbor_decoder.CBORDecoder.invariant, core.slice.Slice.len]
  all_goals grind

theorem cbor_decoder.CBORDecoder.bytes_sized.spec.proof
  (self : cbor_decoder.CBORDecoder) (expected_size : Std.Usize) :
  cbor_decoder.CBORDecoder.bytes_sized.spec self expected_size
  := by
  unfold cbor_decoder.CBORDecoder.bytes_sized.spec cbor_decoder.CBORDecoder.bytes_sized
  simp only [cbor_decoder.CBORDecoder.bytes_sized.post_eq]
  hax_mvcgen [cbor_decoder.CBORDecoder.invariant, core.slice.Slice.len,
    core.result.Result.Insts.CoreOpsTry_traitTryTResultInfallibleE.branch.eq_def,
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResultInfallibleE.from_residual,
    core.convert.From.Blanket.from]
  all_goals grind

theorem cbor_decoder.CBORDecoder.array.spec.proof
  (self : cbor_decoder.CBORDecoder) :
  cbor_decoder.CBORDecoder.array.spec self
  := by
  unfold cbor_decoder.CBORDecoder.array.spec cbor_decoder.CBORDecoder.array
  simp only [cbor_decoder.CBORDecoder.array.post_eq]
  hax_mvcgen [cbor_decoder.CBORDecoder.invariant, core.slice.Slice.len,
    core.result.Result.Insts.CoreOpsTry_traitTryTResultInfallibleE.branch.eq_def,
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResultInfallibleE.from_residual,
    core.convert.From.Blanket.from, cbor_decoder.CBORDecoder.info_of,
    cbor_decoder.CBORDecoder.type_of]
  all_goals grind

theorem cbor_decoder.CBORDecoder.map.spec.proof
  (self : cbor_decoder.CBORDecoder) :
  cbor_decoder.CBORDecoder.map.spec self
  := by
  unfold cbor_decoder.CBORDecoder.map.spec cbor_decoder.CBORDecoder.map
  simp only [cbor_decoder.CBORDecoder.map.post_eq]
  hax_mvcgen [cbor_decoder.CBORDecoder.invariant, core.slice.Slice.len,
    core.result.Result.Insts.CoreOpsTry_traitTryTResultInfallibleE.branch.eq_def,
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResultInfallibleE.from_residual,
    core.convert.From.Blanket.from, cbor_decoder.CBORDecoder.info_of,
    cbor_decoder.CBORDecoder.type_of]
  all_goals grind

theorem cbor_decoder.CBORDecoder.as_usize.spec.proof
  (self : cbor_decoder.CBORDecoder) (b : Std.U8) :
  cbor_decoder.CBORDecoder.as_usize.spec self b
  := by
  unfold cbor_decoder.CBORDecoder.as_usize.spec
  simp only [cbor_decoder.CBORDecoder.as_usize.post_eq]
  hax_mvcgen [cbor_decoder.CBORDecoder.invariant, core.slice.Slice.len]
  all_goals grind

theorem cbor_decoder.CBORDecoder.any_as_encoded.spec.proof
  (self : cbor_decoder.CBORDecoder) :
  cbor_decoder.CBORDecoder.any_as_encoded.spec self
  := by
  unfold cbor_decoder.CBORDecoder.any_as_encoded.spec cbor_decoder.CBORDecoder.any_as_encoded.pre
  simp only [cbor_decoder.CBORDecoder.any_as_encoded.post_eq,
    cbor_decoder.CBORDecoder.any_as_encoded.eq_loop, cbor_decoder.CBORDecoder.invariant.holds_iff]
  intro h
  exact cbor_decoder.CBORDecoder.any_as_encoded_loop.triple _ _ _ _ (Nat.le_refl _) h

theorem error.LAKEError.Insts.CoreConvertFromCBORError.from.spec.proof
  (error1 : cbor_decoder.CBORError) :
  error.LAKEError.Insts.CoreConvertFromCBORError.from.spec error1
  := by
  unfold error.LAKEError.Insts.CoreConvertFromCBORError.from.spec
    error.LAKEError.Insts.CoreConvertFromCBORError.from
  hax_mvcgen

end lakers_shared
