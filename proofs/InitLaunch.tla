--------------------------- MODULE InitLaunch ---------------------------
\* One eligible service, at most one launch failure, no external stop.
\* A socket client may arrive before, during or after failure recovery.
VARIABLES socket, setup, automatic, queued, phase, failed, armed
vars == <<socket, setup, automatic, queued, phase, failed, armed>>
Init == /\ socket \in BOOLEAN /\ setup \in BOOLEAN /\ automatic \in BOOLEAN
        /\ queued = FALSE /\ failed = FALSE
        /\ phase \in (IF socket THEN {"listen","pending"} ELSE {"pending"})
        /\ armed = (phase = "listen")
Arrival == /\ socket /\ ~queued /\ queued' = TRUE
           /\ UNCHANGED <<socket, setup, automatic, phase, failed, armed>>
Attempt == /\ phase = "pending" \/ (phase = "listen" /\ queued /\ armed)
           /\ phase' = IF setup THEN "setup" ELSE "run"
           /\ armed' = FALSE
           /\ UNCHANGED <<socket, setup, automatic, queued, failed>>
ReapSetup == /\ phase = "setup" /\ phase' = "run"
             /\ UNCHANGED <<socket, setup, automatic, queued, failed, armed>>
\* Both errors before spawn and rejected spawns reach the return handler.
Error == /\ phase \in {"setup","run"} /\ ~failed /\ failed' = TRUE
         /\ phase' = IF socket \/ automatic THEN "delay" ELSE "failed"
         /\ armed' = socket
         /\ UNCHANGED <<socket, setup, automatic, queued>>
Expiry == /\ phase = "delay"
          /\ phase' = IF socket THEN "listen" ELSE "pending"
          /\ UNCHANGED <<socket, setup, automatic, queued, failed, armed>>
Success == /\ phase = "run" /\ phase' = "running"
           /\ UNCHANGED <<socket, setup, automatic, queued, failed, armed>>
Done == /\ phase \in {"running","failed"} /\ UNCHANGED vars
Next == Arrival \/ Attempt \/ ReapSetup \/ Error \/ Expiry \/ Success \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Attempt) /\ WF_vars(ReapSetup)
        /\ WF_vars(Expiry) /\ WF_vars(Success)
Listener == armed <=> (socket /\ phase \in {"listen","delay"})
Terminal == failed /\ ~socket /\ ~automatic => phase = "failed"
Progress == (~socket \/ queued) ~> (phase \in {"running","failed"})
Recover == failed /\ (queued \/ (~socket /\ automatic)) ~> (phase = "running")
=========================================================================
