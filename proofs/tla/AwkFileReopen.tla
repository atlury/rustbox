---- MODULE AwkFileReopen ----
EXTENDS Naturals

CONSTANT BuggyMode
VARIABLES path, handle, stage, written
vars == <<path, handle, stage, written>>

\* IDs denote distinct (device, inode) pairs. 1 is the original file.
Init == /\ path = 1 /\ handle = 1 /\ stage = "open" /\ written = {}

Rename == /\ path = 1 /\ path' = 2
          /\ UNCHANGED <<handle, stage, written>>

Park == /\ stage = "open" /\ stage' = "parked" /\ handle' = 0
        /\ UNCHANGED <<path, written>>

Reopen == /\ stage = "parked" /\ handle' = path /\ stage' = "checking"
          /\ UNCHANGED <<path, written>>

Check == /\ stage = "checking"
         /\ stage' = IF BuggyMode \/ handle = 1 THEN "open" ELSE "failed"
         /\ UNCHANGED <<path, handle, written>>

Write == /\ stage = "open" /\ written' = written \cup {handle}
         /\ UNCHANGED <<path, handle, stage>>

Next == Rename \/ Park \/ Reopen \/ Check \/ Write \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars

OriginalOnly == written \subseteq {1}
====
