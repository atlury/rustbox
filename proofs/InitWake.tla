---------------------------- MODULE InitWake ----------------------------
EXTENDS Naturals
\* One persistent shutdown file. Deliver a single notification at any
\* boundary, including between draining inotify and reading the flag.
VARIABLES pc, file, event, watching
vars == <<pc,file,event,watching>>
Init == /\ pc = "drain" /\ file = FALSE /\ event = FALSE /\ watching \in BOOLEAN
Post == /\ ~file /\ file' = TRUE /\ event' = watching /\ UNCHANGED <<pc,watching>>
Drain == /\ pc = "drain" /\ pc' = "check" /\ event' = FALSE
         /\ UNCHANGED <<file,watching>>
Check == /\ pc = "check" /\ pc' = IF file THEN "stop" ELSE "sleep"
         /\ UNCHANGED <<file,event,watching>>
Wake == /\ pc = "sleep" /\ (event \/ ~watching) /\ pc' = "drain"
        /\ UNCHANGED <<file,event,watching>>
Stop == /\ pc = "stop" /\ UNCHANGED vars
Drive == Drain \/ Check \/ Wake \/ Stop
Spec == Init /\ [][Drive \/ Post]_vars /\ WF_vars(Drive)
NoLostWake == pc = "sleep" /\ file /\ watching => event
Observed == file ~> (pc = "stop")
=========================================================================
