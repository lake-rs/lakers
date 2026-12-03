module
public import Aeneas
public import CoreModels
public import LakersShared.Extraction.Types
public import LakersShared.Extraction.Funs
public import LakersShared.Extraction.Specs
public import LakersShared.Verification.CborDecoder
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

theorem conn_id.ConnIdType.classify.spec.proof (byte : Std.U8) :
  conn_id.ConnIdType.classify.spec byte
  := by
  unfold conn_id.ConnIdType.classify.spec conn_id.ConnIdType.classify
  hax_mvcgen

theorem conn_id.ConnIdType.length.spec.proof (self : conn_id.ConnIdType) :
  conn_id.ConnIdType.length.spec self
  := by
  unfold conn_id.ConnIdType.length.spec conn_id.ConnIdType.length
  hax_mvcgen
  all_goals scalar_tac

theorem conn_id.ConnId.invariant.spec.proof (self : conn_id.ConnId) :
  conn_id.ConnId.invariant.spec self
  := by
  unfold conn_id.ConnId.invariant.spec conn_id.ConnId.invariant
  hax_mvcgen [conn_id.ConnIdType.classify, conn_id.ConnIdType.length]
  all_goals first | grind | scalar_tac

theorem conn_id.ConnId.from_int_raw.spec.proof (raw : Std.U8) :
  conn_id.ConnId.from_int_raw.spec raw
  := by
  unfold conn_id.ConnId.from_int_raw.spec conn_id.ConnId.from_int_raw
  intro hpre
  hax_mvcgen [conn_id.ConnId.invariant, conn_id.ConnIdType.classify, conn_id.ConnIdType.length,
    consts.MAX_CONNID_ENCODED_LEN]
  all_goals grind

end lakers_shared
