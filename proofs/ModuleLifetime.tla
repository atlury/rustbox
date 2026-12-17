-------------------------- MODULE ModuleLifetime --------------------------
EXTENDS Naturals
\* Split each modprobe at the provider insertion. A concurrent rmmod may
\* succeed in that interval. The kernel checks dependencies at insertion.
Users == {"msdos", "vfat"}
VARIABLES fat, loaded, phase, removed
vars == <<fat, loaded, phase, removed>>
Init == /\ fat = FALSE /\ loaded = {} /\ removed = FALSE
        /\ phase = [i \in Users |-> "start"]
Finish(i, result) == phase' = [phase EXCEPT ![i] = result]
Provide(i) == /\ phase[i] = "start"
              /\ fat' = TRUE /\ Finish(i, "ready")
              /\ UNCHANGED <<loaded, removed>>
Use(i) == /\ phase[i] = "ready"
          /\ \/ /\ fat /\ loaded' = loaded \cup {i} /\ Finish(i, "active")
             \/ /\ UNCHANGED loaded /\ Finish(i, "failed")
          /\ UNCHANGED <<fat, removed>>
Release(i) == /\ phase[i] = "active"
              /\ loaded' = loaded \ {i} /\ Finish(i, "done")
              /\ UNCHANGED <<fat, removed>>
Remove == /\ ~removed /\ removed' = TRUE
          /\ fat' = IF loaded = {} THEN FALSE ELSE fat
          /\ UNCHANGED <<loaded, phase>>
Done == removed /\ \A i \in Users : phase[i] \in {"done", "failed"}
Next == (Done /\ UNCHANGED vars)
        \/ Remove \/ (\E i \in Users : Provide(i) \/ Use(i) \/ Release(i))
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Safe == /\ (loaded # {} => fat)
        /\ loaded = {i \in Users : phase[i] = "active"}
Held == [][loaded # {} => fat']_vars
Terminates == <>Done
==========================================================================
