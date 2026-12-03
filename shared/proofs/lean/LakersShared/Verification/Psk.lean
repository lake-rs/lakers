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

theorem psk.BufferPsk.invariant.spec.proof (self : psk.BufferPsk) :
  psk.BufferPsk.invariant.spec self
  := by
  unfold psk.BufferPsk.invariant.spec psk.BufferPsk.invariant
  hax_mvcgen [buffer.LakeBuffer.invariant]

theorem psk.BufferPsk.new_from_slice.spec.proof (slice : Slice Std.U8) :
  psk.BufferPsk.new_from_slice.spec slice
  := by
  unfold psk.BufferPsk.new_from_slice.spec psk.BufferPsk.new_from_slice
  hax_mvcgen [psk.BufferPsk.invariant, core.slice.Slice.len, buffer.LakeBuffer.invariant]

theorem psk.BufferPsk.as_slice.spec.proof (self : psk.BufferPsk) :
  psk.BufferPsk.as_slice.spec self
  := by
  unfold psk.BufferPsk.as_slice.spec psk.BufferPsk.as_slice
  hax_mvcgen [psk.BufferPsk.invariant, buffer.LakeBuffer.invariant, core.slice.Slice.len]
  all_goals grind

end lakers_shared
