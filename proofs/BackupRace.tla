------------------------------ MODULE BackupRace ------------------------------
EXTENDS Naturals, Sequences
\* Independent old destinations competing for the same numbered backup slot.
Writers == 1..2
VARIABLES saved, target, pending, moved
vars == <<saved, target, pending, moved>>
Init == /\ saved = <<0>>
        /\ target = [i \in Writers |-> 0]
        /\ pending = Writers /\ moved = {}
Scan(i) == /\ target[i] = 0
           /\ target' = [target EXCEPT ![i] = Len(saved) + 1]
           /\ UNCHANGED <<saved, pending, moved>>
CONSTANT NoReplace
Rename(i) ==
    /\ target[i] > 0 /\ pending' = pending \ {i}
    /\ UNCHANGED target
    /\ IF target[i] > Len(saved)
          THEN /\ saved' = Append(saved,i) /\ moved' = moved \cup {i}
          ELSE IF NoReplace THEN UNCHANGED <<saved,moved>>
               ELSE /\ saved' = [saved EXCEPT ![target[i]] = i]
                    /\ moved' = moved \cup {i}
Next == (\E i \in pending : Scan(i) \/ Rename(i)) \/ (pending = {} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Preserved == /\ saved[1] = 0
             /\ \A i \in Writers : (i \in moved) <=> (\E j \in DOMAIN saved : saved[j] = i)
Finished == <>(pending = {})
===============================================================================
