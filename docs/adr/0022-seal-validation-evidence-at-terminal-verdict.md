# Seal Validation Evidence at the terminal verdict

A Waiting Validation Run keeps its immutable run header and prior Evidence Events while accepting only causally ordered append-only evidence for one matching Approval Decision. The first terminal Validation Verdict seals the timeline against further inserts. This preserves one run identity across refresh and process restart without mutating prior evidence or replacing the waiting run with a synthetic retry.
