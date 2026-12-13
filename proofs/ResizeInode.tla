--------------------------- MODULE ResizeInode ---------------------------
(* The directory entry may change after setup. An existing output uses its
   pinned inode; a missing output is created by exclusive openat. *)
CONSTANT Inodes
VARIABLES name, initial, phase, handle, changed
vars == <<name, initial, phase, handle, changed>>
Init == /\ name \in Inodes \cup {"missing"} /\ initial = name
        /\ phase = "prepared" /\ handle = initial /\ changed = {}
Rename == /\ name' \in Inodes \cup {"missing"} /\ UNCHANGED <<initial,phase,handle,changed>>
Open == /\ phase = "prepared"
        /\ IF initial # "missing" THEN /\ phase' = "open" /\ UNCHANGED <<handle,name>>
           ELSE IF name # "missing" THEN /\ phase' = "failed" /\ UNCHANGED <<handle,name>>
                ELSE /\ phase' = "open" /\ handle' = "fresh" /\ name' = handle'
        /\ UNCHANGED <<initial,changed>>
Resize == /\ phase = "open" /\ changed' = {handle} /\ phase' = "done"
          /\ UNCHANGED <<initial,handle,name>>
Next == Rename \/ Open \/ Resize
Spec == Init /\ [][Next]_vars
OperandOnly == changed \subseteq {IF initial = "missing" THEN "fresh" ELSE initial}
=========================================================================
