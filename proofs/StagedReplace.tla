---------------------------- MODULE StagedReplace ----------------------------
EXTENDS Naturals
CONSTANT Staged
VARIABLES pc, target, published, removed
vars == <<pc, target, published, removed>>
Writers == 1..2
\* Distinct sources and private temporary names. No backup or external unlink.
\* 0 denotes the old file, 3 a partial file visible under the final name.
Init == /\ pc = [i \in Writers |-> 0] /\ target = 0
        /\ published = {} /\ removed = {}
Advance(i,k) == pc' = [pc EXCEPT ![i] = k]
Write(i) == /\ pc[i] = 0 /\ Advance(i,1)
            /\ target' = IF Staged THEN target ELSE 3
            /\ UNCHANGED <<published,removed>>
Prepare(i) == /\ pc[i] = 1 /\ Advance(i,2)
              /\ UNCHANGED <<target,published,removed>>
Publish(i) == /\ pc[i] = 2 /\ Advance(i,3)
              /\ target' = i /\ published' = published \cup {i}
              /\ UNCHANGED removed
Remove(i) == /\ pc[i] = 3 /\ Advance(i,4)
             /\ removed' = removed \cup {i} /\ UNCHANGED <<target,published>>
Fault(i) == /\ pc[i] < 4 /\ Advance(i,4)
            /\ UNCHANGED <<target,published,removed>>
Done == \A i \in Writers : pc[i] = 4
Next == (\E i \in Writers : Write(i) \/ Prepare(i) \/ Publish(i) \/ Remove(i) \/ Fault(i))
        \/ (Done /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Preserved == /\ removed \subseteq published
             /\ IF published = {} THEN target = 0 ELSE target \in published
Finished == <>Done
=============================================================================
