----------------------------- MODULE InitMutex -----------------------------
EXTENDS Naturals, FiniteSets
VARIABLES held, pc
vars == <<held, pc>>
Threads == 1..3
Init == /\ held = FALSE /\ pc = [i \in Threads |-> "try"]
\* Weak compare_exchange may fail spuriously. A relaxed poll grants no guard.
Acquire(i) == /\ pc[i] = "try" /\ ~held /\ held' = TRUE
              /\ pc' = [pc EXCEPT ![i] = "guard"]
Retry(i) == /\ pc[i] = "try" /\ UNCHANGED held
            /\ pc' = [pc EXCEPT ![i] = "poll"]
Poll(i) == /\ pc[i] = "poll" /\ UNCHANGED held
           /\ \E v \in {"try", "poll"} : pc' = [pc EXCEPT ![i] = v]
Release(i) == /\ pc[i] = "guard" /\ held' = FALSE
              /\ pc' = [pc EXCEPT ![i] = "try"]
Next == \E i \in Threads : Acquire(i) \/ Retry(i) \/ Poll(i) \/ Release(i)
Spec == Init /\ [][Next]_vars
Exclusive == Cardinality({i \in Threads : pc[i] = "guard"}) = IF held THEN 1 ELSE 0
=============================================================================
