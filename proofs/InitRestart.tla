------------------------- MODULE InitRestart -------------------------
\* One running service, one manual restart, optional predicate absent.
\* A blocking predicate can change before or after signal delivery/reap.
VARIABLES socket, phase, required, requested, listener
vars == <<socket, phase, required, requested, listener>>
Init == /\ socket \in BOOLEAN /\ phase = "running"
        /\ required = TRUE /\ requested = FALSE /\ listener = FALSE

Request == /\ phase = "running" /\ ~requested
           /\ phase' = "restarting" /\ requested' = TRUE
           /\ UNCHANGED <<socket, required, listener>>
Change == /\ required' = ~required
          /\ phase' = IF required /\ phase = "running" THEN "stopping"
                      ELSE IF ~required /\ phase = "stopped" /\ ~socket
                           THEN "pending" ELSE phase
          /\ UNCHANGED <<socket, requested, listener>>
Reap == /\ phase \in {"stopping","restarting"}
        /\ phase' = IF phase = "restarting" THEN "manual"
                    ELSE IF required /\ ~socket THEN "pending" ELSE "stopped"
        /\ listener' = (socket /\ phase = "stopping")
        /\ UNCHANGED <<socket, required, requested>>
Launch == /\ required /\ phase \in {"pending","manual"}
          /\ phase' = "running"
          /\ UNCHANGED <<socket, required, requested, listener>>
Next == Request \/ Change \/ Reap \/ Launch
Spec == Init /\ [][Next]_vars /\ WF_vars(Reap) /\ WF_vars(Launch)
Armed == listener <=> (socket /\ phase = "stopped")
Gated == phase = "running" => required
Resume == (<>[]required) => <>[](phase = "running" \/ listener)
Manual == (phase = "manual" /\ required) ~> (phase = "running" \/ ~required)
======================================================================
