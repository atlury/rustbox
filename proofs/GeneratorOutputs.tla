------------------------ MODULE GeneratorOutputs ------------------------
EXTENDS Naturals, FiniteSets
\* File numbers denote the relative order of pinned (device, inode) pairs.
\* Two processes request the same pair. A third overlaps
\* only the second output. Production sorts before locking, writes, then closes.
W == {1, 2, 3}
Files == {1, 2}
Targets(w) == IF w = 3 THEN {2} ELSE Files
VARIABLES held, done, written
vars == <<held, done, written>>
Init == /\ held = [w \in W |-> {}]
        /\ done = {}
        /\ written = {}
Acquire(w, f) ==
    /\ w \notin written /\ f \in Targets(w) \ held[w]
    /\ \A g \in Targets(w) : g < f => g \in held[w]
    /\ \A other \in W : f \notin held[other]
    /\ held' = [held EXCEPT ![w] = @ \cup {f}]
    /\ UNCHANGED <<done, written>>
Write(w) == /\ w \notin written /\ held[w] = Targets(w)
            /\ written' = written \cup {w}
            /\ UNCHANGED <<held, done>>
Close(w, f) == /\ w \in written /\ f \in held[w]
               /\ held' = [held EXCEPT ![w] = @ \ {f}]
               /\ done' = IF held'[w] = {} THEN done \cup {w} ELSE done
               /\ UNCHANGED written
Next == (\E w \in W : Write(w) \/ (\E f \in Files : Acquire(w,f) \/ Close(w,f)))
        \/ (done = W /\ UNCHANGED vars)
Exclusive == \A a,b \in W : a # b => held[a] \cap held[b] = {}
=============================================================================
