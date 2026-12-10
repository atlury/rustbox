---- MODULE ArCreate ----
EXTENDS Naturals
CONSTANT NoReplace
VARIABLES dest, first, phase
vars == <<dest, first, phase>>
Writers == {1, 2}

\* Zero denotes a free name and three denotes a pre-existing destination.
Init == /\ dest \in {0, 3} /\ first = dest
        /\ phase = [i \in Writers |-> "start"]

Prepare(i) == /\ phase[i] = "start"
              /\ phase' = [phase EXCEPT ![i] = IF dest = 0 THEN "staged" ELSE "done"]
              /\ UNCHANGED <<dest, first>>

Publish(i) == /\ phase[i] = "staged"
              /\ phase' = [phase EXCEPT ![i] = "done"]
              /\ IF dest = 0 \/ ~NoReplace
                    THEN /\ dest' = i /\ first' = IF first = 0 THEN i ELSE first
                    ELSE UNCHANGED <<dest, first>>

Next == \E i \in Writers : Prepare(i) \/ Publish(i)
Spec == Init /\ [][Next]_vars
FirstArchivePreserved == first = dest
====
