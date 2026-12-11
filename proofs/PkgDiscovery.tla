--------------------------- MODULE PkgDiscovery ---------------------------
(* After a directory entry has been enumerated, openat2 resolves its current
   target beneath the pinned directory. Reopening the verified descriptor
   must continue to refer to the pinned regular inode across further swaps. *)
Targets == {"absent", "outside", "fifo", "fileA", "fileB"}
Regular == {"fileA","fileB"}
VARIABLES target, phase, observed, pinned, result
vars == <<target, phase, observed, pinned, result>>
Init == /\ target \in Targets /\ phase = "list"
        /\ observed = "absent" /\ pinned = "absent" /\ result = "absent"
Swap == /\ target' \in Targets /\ UNCHANGED <<phase, observed, pinned, result>>
List == /\ phase = "list" /\ observed' = target
        /\ phase' = IF target = "absent" THEN "done" ELSE "resolve"
        /\ UNCHANGED <<target, pinned, result>>
Resolve == /\ phase = "resolve"
           /\ pinned' = IF target \in Regular THEN target ELSE "absent"
           /\ phase' = IF target \in Regular THEN "read" ELSE "done"
           /\ UNCHANGED <<target, observed, result>>
Read == /\ phase = "read" /\ result' = pinned /\ phase' = "done"
        /\ UNCHANGED <<target, observed, pinned>>
Next == Swap \/ List \/ Resolve \/ Read
Spec == Init /\ [][Next]_vars /\ WF_vars(List) /\ WF_vars(Resolve) /\ WF_vars(Read)
Confined == result = "absent" \/ (observed # "absent" /\ result \in Regular /\ result = pinned)
Stops == <>(phase = "done")
==========================================================================
