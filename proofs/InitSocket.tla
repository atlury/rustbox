----------------------------- MODULE InitSocket -----------------------------
EXTENDS Naturals
\* One socket, two independent wakeup sources. Time can advance between
\* building the poll set and entering poll. A queued connection stays ready.
VARIABLES now, deadline, queued, watching, timeout, phase
vars == <<now, deadline, queued, watching, timeout, phase>>
Init == /\ now = 0 /\ deadline \in 0..2 /\ queued \in BOOLEAN
        /\ watching = FALSE /\ timeout = 0 /\ phase = "prepare"
Prepare == /\ phase = "prepare"
           /\ watching' = (now >= deadline)
           /\ timeout' = IF now < deadline THEN deadline - now ELSE 0
           /\ phase' = "wait"
           /\ UNCHANGED <<now, deadline, queued>>
Time == /\ now < 3 /\ now' = now + 1
        /\ UNCHANGED <<deadline, queued, watching, timeout, phase>>
Request == /\ ~queued /\ queued' = TRUE
           /\ UNCHANGED <<now, deadline, watching, timeout, phase>>
Wake == /\ phase = "wait"
        /\ (IF watching THEN queued ELSE now >= deadline)
        /\ phase' = IF watching THEN "running" ELSE "prepare"
        /\ UNCHANGED <<now, deadline, watching, timeout, queued>>
Next == Prepare \/ Time \/ Request \/ Wake
Spec == Init /\ [][Next]_vars /\ WF_vars(Prepare) /\ WF_vars(Wake) /\ WF_vars(Time)
NoLostListener == phase = "wait" => (watching <=> timeout = 0)
NoEarlyStart == phase = "running" => queued /\ now >= deadline
Progress == queued ~> (phase = "running")
=============================================================================
