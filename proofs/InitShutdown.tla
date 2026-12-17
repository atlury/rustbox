--------------------------- MODULE InitShutdown ---------------------------
EXTENDS Naturals
\* A short batch, one asynchronous request, a broadcast helper and umount.
\* An already admitted command can finish. The next command samples pending.
VARIABLES phase, left, pending, posted, admitted, cutoff, child, lateKill
vars == <<phase,left,pending,posted,admitted,cutoff,child,lateKill>>
Init == /\ phase = "batch" /\ left = 3 /\ pending = FALSE /\ posted = FALSE
        /\ admitted = 0 /\ cutoff = 0 /\ child = "none" /\ lateKill = FALSE

Signal == /\ ~posted /\ posted' = TRUE /\ pending' = TRUE
          /\ cutoff' = IF pending THEN cutoff ELSE admitted
          /\ UNCHANGED <<phase,left,admitted,child,lateKill>>
Command == /\ phase = "batch" /\ left > 0 /\ left' = left - 1
           /\ admitted' = IF pending THEN admitted ELSE admitted+1
           /\ pending' \in IF pending THEN {TRUE} ELSE BOOLEAN
           /\ cutoff' = IF ~pending /\ pending' THEN admitted' ELSE cutoff
           /\ UNCHANGED <<phase,posted,child,lateKill>>
Start == /\ phase = "batch" /\ left = 0 /\ pending
         /\ child' \in {"none","live"}
         /\ phase' = IF child' = "none" THEN "sync" ELSE "wait"
         /\ UNCHANGED <<left,pending,posted,admitted,cutoff,lateKill>>
Exit == /\ child = "live" /\ child' = "zombie"
        /\ UNCHANGED <<phase,left,pending,posted,admitted,cutoff,lateKill>>
Wait == /\ phase \in {"wait","retry"}
        /\ child' \in IF child = "zombie" THEN {"reaped","zombie"} ELSE {child}
        /\ phase' = IF child' = "reaped" \/ phase = "retry" THEN "sync" ELSE "kill"
        /\ UNCHANGED <<left,pending,posted,admitted,cutoff,lateKill>>
Kill == /\ phase = "kill" /\ phase' = "retry"
        /\ lateKill' = (child \in {"none","reaped"})
        /\ UNCHANGED <<child,left,pending,posted,admitted,cutoff>>
Sync == /\ phase = "sync"
        /\ phase' = IF child \in {"none","reaped"} THEN "umount" ELSE "fallback"
        /\ UNCHANGED <<child,left,pending,posted,admitted,cutoff,lateKill>>
Finish == /\ phase \in {"umount","fallback","park"} /\ phase' = "park"
          /\ UNCHANGED <<child,left,pending,posted,admitted,cutoff,lateKill>>
Drive == Command \/ Start \/ Wait \/ Kill \/ Sync \/ Finish
Spec == Init /\ [][Signal \/ Exit \/ Drive]_vars /\ WF_vars(Drive)
NoLaterWork == pending => admitted = cutoff
HelperSafe == ~lateKill /\ (phase = "umount" => child \in {"none","reaped"})
\* Assumes returning syscalls and fair deadline checks. Park also represents
\* a successful terminal power operation.
Terminates == pending ~> (phase = "park")
=============================================================================
