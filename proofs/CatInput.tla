------------------------------ MODULE CatInput ------------------------------
(* One named regular input and an inherited regular output. Either directory
   entry can be rebound to another inode while the descriptors stay live. *)
CONSTANT Inodes
VARIABLES name, stdout, pin, reader, phase
vars == <<name, stdout, pin, reader, phase>>
Init == /\ name \in Inodes /\ stdout \in Inodes
        /\ pin = "none" /\ reader = "none" /\ phase = "lookup"
Rename == /\ name' \in Inodes /\ UNCHANGED <<stdout, pin, reader, phase>>
Pin == /\ phase = "lookup" /\ pin' = name /\ phase' = "open"
       /\ UNCHANGED <<name, stdout, reader>>
Open == /\ phase = "open" /\ reader' = pin /\ phase' = "compare"
        /\ UNCHANGED <<name, stdout, pin>>
Compare == /\ phase = "compare"
           /\ phase' = IF reader = stdout THEN "reject" ELSE "copy"
           /\ UNCHANGED <<name, stdout, pin, reader>>
Next == Rename \/ Pin \/ Open \/ Compare
Spec == Init /\ [][Next]_vars
SafeCopy == phase = "copy" => reader = pin /\ reader # stdout
=============================================================================
