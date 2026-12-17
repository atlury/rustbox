----------------------------- MODULE FollowAppend -----------------------------
EXTENDS Naturals, Sequences
CONSTANT Pinned
VARIABLES size, limit, renamed, output, failed
vars == <<size, limit, renamed, output, failed>>

\* Initially two records exist and tail -n1 starts at the second.
Init == /\ size = 2 /\ limit = 2 /\ output = <<>>
        /\ renamed = FALSE /\ failed = FALSE
Grow == /\ size < 5 /\ size' = size + 1
          /\ UNCHANGED <<limit, renamed, output, failed>>
Rename == /\ ~renamed /\ renamed' = TRUE
          /\ UNCHANGED <<size, limit, output, failed>>
Cursor == 1 + Len(output)
Read == /\ ~failed /\ Cursor < limit
        /\ output' = Append(output, IF renamed /\ ~Pinned THEN 99 ELSE Cursor + 1)
        /\ UNCHANGED <<size, limit, renamed, failed>>
Sample == /\ ~failed /\ Cursor = limit /\ size > limit /\ limit' = size
          /\ UNCHANGED <<size, renamed, output, failed>>
Fault == /\ ~failed /\ failed' = TRUE
         /\ UNCHANGED <<size, limit, renamed, output>>
Reader == Read \/ Sample
Next == Grow \/ Rename \/ Reader \/ Fault \/ ((failed \/ Cursor = size) /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Reader)
Preserved == /\ Cursor <= limit /\ limit <= size
             /\ output = SubSeq(<<1,2,3,4,5>>, 2, Cursor)
CaughtUp == []<>(failed \/ Cursor = size)
FaultStops == [][failed => (failed' /\ UNCHANGED output)]_vars
===============================================================================
