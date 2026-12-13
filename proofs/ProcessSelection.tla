----------------------- MODULE ProcessSelection -----------------------
EXTENDS Naturals
\* One PID slot and up to three successive occupants. Different occupants can
\* have identical names, arguments and start ticks. Only the kernel handle
\* knows the generation. There is no numeric-PID fallback.
VARIABLES gen, live, matches, phase, pinned, observed, checked, delivered
vars == <<gen,live,matches,phase,pinned,observed,checked,delivered>>

Init == /\ gen = 1 /\ live = TRUE /\ matches \in BOOLEAN
        /\ phase = "open" /\ pinned = 0 /\ observed = 0 /\ checked = 0 /\ delivered = 0
Retire == /\ live /\ phase # "done" /\ live' = FALSE
          /\ UNCHANGED <<gen,matches,phase,pinned,observed,checked,delivered>>
Reuse == /\ ~live /\ gen < 3 /\ phase # "done"
         /\ gen' = gen + 1 /\ live' = TRUE /\ matches' \in BOOLEAN
         /\ UNCHANGED <<phase,pinned,observed,checked,delivered>>
Change == /\ live /\ phase # "done" /\ matches' = ~matches
          /\ UNCHANGED <<gen,live,phase,pinned,observed,checked,delivered>>
Open == /\ phase = "open" /\ pinned' = IF live THEN gen ELSE 0
        /\ phase' = IF live THEN "select" ELSE "done"
        /\ UNCHANGED <<observed,checked,delivered>>
Select == /\ phase = "select"
          /\ observed' = IF live /\ matches THEN gen ELSE 0
          /\ phase' = IF observed' # 0 THEN "check" ELSE "done"
          /\ UNCHANGED <<pinned,checked,delivered>>
Check == /\ phase = "check"
         /\ checked' = IF live /\ matches THEN gen ELSE 0
         /\ phase' = IF checked' # 0 THEN "send" ELSE "done"
         /\ UNCHANGED <<pinned,observed,delivered>>
Send == /\ phase = "send"
        /\ delivered' = IF live /\ pinned = gen THEN pinned ELSE 0
        /\ phase' = "done" /\ UNCHANGED <<pinned,observed,checked>>
Step == /\ Open \/ Select \/ Check \/ Send
        /\ UNCHANGED <<gen,live,matches>>
Next == Step \/ Retire \/ Reuse \/ Change
Spec == Init /\ [][Next]_vars /\ WF_vars(Step)
NoReplacement == delivered # 0 =>
    delivered = observed /\ delivered = checked /\ delivered = pinned
Progress == <>(phase = "done")
=============================================================================
