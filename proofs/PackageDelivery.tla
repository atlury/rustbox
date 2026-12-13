------------------------- MODULE PackageDelivery -------------------------
EXTENDS Naturals
\* One enabled service at v1. The new index identifies a two-chunk package.
\* A failed attempt may end before either chunk. Restart is orderly. An
\* accepted install and its successful hook form a single abstract step.
VARIABLES phase, indexed, chunks, failed, disk, running, hooks, restarts
vars == <<phase, indexed, chunks, failed, disk, running, hooks, restarts>>
Init == /\ phase = "index" /\ indexed = FALSE /\ chunks = 0 /\ failed = FALSE
        /\ disk = 1 /\ running = 1 /\ hooks = 1 /\ restarts = 0
Index == /\ phase = "index" /\ indexed' = TRUE /\ phase' = "open"
         /\ UNCHANGED <<chunks, failed, disk, running, hooks, restarts>>
Open == /\ phase = "open" /\ indexed /\ chunks' = 0 /\ phase' = "read"
        /\ UNCHANGED <<indexed, failed, disk, running, hooks, restarts>>
Read == /\ phase = "read" /\ chunks < 2 /\ chunks' = chunks + 1
        /\ UNCHANGED <<phase, indexed, failed, disk, running, hooks, restarts>>
End == /\ phase = "read" /\ (chunks = 2 \/ ~failed)
       /\ phase' = IF chunks = 2 THEN "publish" ELSE "retry"
       /\ failed' = (failed \/ chunks < 2)
       /\ UNCHANGED <<indexed, chunks, disk, running, hooks, restarts>>
Retry == /\ phase = "retry" /\ phase' \in {"open","shutdown"}
         /\ UNCHANGED <<indexed, chunks, failed, disk, running, hooks, restarts>>
Publish == /\ phase = "publish" /\ phase' = "shutdown"
           /\ disk' = 2 /\ hooks' = hooks + 1
           /\ UNCHANGED <<indexed, chunks, failed, running, restarts>>
Shutdown == /\ phase = "shutdown" /\ phase' = "boot"
            /\ running' = 0 /\ chunks' = 0
            /\ UNCHANGED <<indexed, failed, disk, hooks, restarts>>
Boot == /\ phase = "boot" /\ running' = disk /\ restarts' = restarts + 1
        /\ phase' = IF disk = 1 THEN "open" ELSE "done"
        /\ UNCHANGED <<indexed, chunks, failed, disk, hooks>>
Next == Index \/ Open \/ Read \/ End \/ Retry \/ Publish \/ Shutdown \/ Boot
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Consistent == /\ hooks = disk /\ hooks \in 1..2 /\ restarts <= 2
              /\ (phase = "retry" => disk = 1 /\ running = 1 /\ indexed)
              /\ (running = 2 => disk = 2)
Whole == [][disk' # disk => (indexed /\ chunks = 2)]_vars
Recovery == <> (phase = "done" /\ running = 2 /\ hooks = 2)
=========================================================================
