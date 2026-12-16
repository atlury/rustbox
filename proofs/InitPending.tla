---------------------------- MODULE InitPending ----------------------------
EXTENDS Integers
\* One coalescing flag. A byte is only a wakeup hint. Generation numbers
\* count stores by handlers, so kernel coalescing before delivery is outside.
VARIABLES issued, taken, flag, wake, bytes, observed
vars == <<issued, taken, flag, wake, bytes, observed>>
Init == /\ issued = 0 /\ taken = 0 /\ flag = FALSE /\ wake = FALSE /\ bytes = 0
        /\ observed = -1
Post == /\ issued < 4 /\ ~wake
        /\ issued' = issued + 1 /\ flag' = TRUE /\ wake' = TRUE
        /\ UNCHANGED <<taken, bytes, observed>>
Write == /\ wake /\ wake' = FALSE
         /\ bytes' \in IF bytes < 2 THEN {bytes, bytes+1} ELSE {bytes}
         /\ UNCHANGED <<issued, taken, flag, observed>>
Drain == /\ bytes > 0 /\ bytes' = 0
         /\ UNCHANGED <<issued, taken, flag, wake, observed>>
\* Snapshot is ghost state for the non-atomic counterexample.
Snapshot == /\ observed = -1 /\ observed' = IF flag THEN issued ELSE taken
            /\ UNCHANGED <<issued, taken, flag, wake, bytes>>
Take == /\ observed # -1 /\ observed' = -1
        /\ taken' = IF flag THEN issued ELSE taken
        /\ flag' = FALSE /\ UNCHANGED <<issued, wake, bytes>>
Next == Post \/ Write \/ Drain \/ Snapshot \/ Take
Spec == Init /\ [][Next]_vars /\ WF_vars(Snapshot) /\ WF_vars(Take)
Pending == flag = (issued > taken)
Progress == (issued > taken) ~> (issued = taken)
=============================================================================
