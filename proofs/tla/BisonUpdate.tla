---- MODULE BisonUpdate ----
EXTENDS Naturals

\* Two updates have prepared independent replacement files after observing
\* an absent backup. Each rename is atomic. Zero denotes an absent name.
CONSTANT NoReplace
VARIABLES source, backup, phase
vars == <<source, backup, phase>>
Writers == {2, 3}

Init == /\ source = 1 /\ backup = 0
        /\ phase = [i \in Writers |-> "ready"]

Save(i) == /\ phase[i] = "ready" /\ source # 0
           /\ IF backup = 0 \/ ~NoReplace THEN
                /\ backup' = source /\ source' = 0
                /\ phase' = [phase EXCEPT ![i] = "saved"]
              ELSE
                /\ UNCHANGED <<source, backup>>
                /\ phase' = [phase EXCEPT ![i] = "done"]

Publish(i) == /\ phase[i] = "saved" /\ source = 0
              /\ source' = i /\ UNCHANGED backup
              /\ phase' = [phase EXCEPT ![i] = "done"]

\* A failed publication can restore the original only into an empty name.
Recover(i) == /\ phase[i] = "saved"
              /\ IF source = 0 THEN /\ source' = backup /\ backup' = 0
                               ELSE UNCHANGED <<source, backup>>
              /\ phase' = [phase EXCEPT ![i] = "done"]

Next == \E i \in Writers : Save(i) \/ Publish(i) \/ Recover(i)
Spec == Init /\ [][Next]_vars
OriginalRecoverable == source = 1 \/ backup = 1
====
