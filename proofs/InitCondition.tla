------------------------- MODULE InitCondition -------------------------
\* One scheduled daemon with one blocking predicate, no automatic retries.
\* A manual hold persists until the next explicit start (outside this run).
VARIABLES phase, ready, action, held
vars == <<phase, ready, action, held>>

Init == /\ phase = "running" /\ ready = TRUE /\ action = "none" /\ held = FALSE

Change ==
    /\ ready' = ~ready
    /\ UNCHANGED held
    /\ IF ready /\ phase = "running"
          THEN /\ phase' = "stopping" /\ action' = "recheck"
          ELSE /\ phase' = IF ~ready /\ ~held /\ phase = "stopped"
                            THEN "pending" ELSE phase
               /\ UNCHANGED action

ManualStop ==
    /\ ~held /\ held' = TRUE /\ UNCHANGED ready
    /\ action' = "none"
    /\ phase' = IF phase \in {"running","stopping"} THEN "stopping" ELSE "stopped"

Reap ==
    /\ phase = "stopping"
    /\ phase' = IF action = "recheck" /\ ready THEN "pending" ELSE "stopped"
    /\ action' = "none"
    /\ UNCHANGED <<ready,held>>

Launch ==
    /\ phase = "pending" /\ ready /\ ~held
    /\ phase' = "running"
    /\ UNCHANGED <<ready,held,action>>

Next == Change \/ ManualStop \/ Reap \/ Launch
Spec == Init /\ [][Next]_vars /\ WF_vars(Reap) /\ WF_vars(Launch)
Hold == held => phase \in {"stopping","stopped"} /\ action = "none"
Recover == (<>[](ready /\ ~held)) => <>[](phase = "running")
Quiesce == (<>[]held) => <>[](phase = "stopped")
=========================================================================
