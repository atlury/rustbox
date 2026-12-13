----------------------------- MODULE SortScratch -----------------------------
EXTENDS Naturals, Sequences
(* An anonymous inode keeps old bytes beyond the latest written extent.
   Two retained descriptors trade roles at the end of each merge pass. *)
VARIABLES source, dest, size, cursor, produced, phase
vars == <<source, dest, size, cursor, produced, phase>>
Init == /\ source = 0 /\ dest = 1 /\ size \in 1..4
        /\ cursor = 0 /\ produced = 0 /\ phase = "merging"
Copy == /\ phase = "merging" /\ cursor < size
        /\ cursor' = cursor+1 /\ produced' \in {produced,produced+1}
        /\ UNCHANGED <<source,dest,size,phase>>
Swap == /\ phase = "merging" /\ cursor = size /\ produced > 0
        /\ source' = dest /\ dest' = source /\ size' = produced
        /\ cursor' = 0 /\ produced' = 0 /\ UNCHANGED phase
Close == /\ phase = "merging" /\ phase' = "closed"
         /\ UNCHANGED <<source,dest,size,cursor,produced>>
Next == Copy \/ Swap \/ Close \/ (phase = "closed" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
BoundedDistinctRuns == /\ source # dest /\ produced <= cursor /\ cursor <= size
==============================================================================
