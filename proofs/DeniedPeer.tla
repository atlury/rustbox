----------------------------- MODULE DeniedPeer ------------------------------
\* One denied caller and one permitted commit on the same workspace.
\* The reader may wait for commit before draining or closing the diagnostic.
CONSTANTS NoRollback, DropBeforeWrite
VARIABLES denied, holder, committed, state, sink, delay
vars == <<denied,holder,committed,state,sink,delay>>
Init == /\ denied = "start" /\ holder = "none" /\ committed = FALSE
        /\ state = "original" /\ sink = "full" /\ delay \in BOOLEAN
Take == /\ denied = "start" /\ holder = "none"
        /\ denied' = "check" /\ holder' = "denied"
        /\ UNCHANGED <<committed,state,sink>>
Deny == /\ denied = "check" /\ denied' = "report"
        /\ holder' = IF DropBeforeWrite THEN "none" ELSE holder
        /\ UNCHANGED <<committed,state,sink>>
Resolve == /\ sink = "full" /\ denied = "report" /\ (~delay \/ committed)
           /\ sink' \in {"closed","drained"} /\ UNCHANGED <<denied,holder,committed,state>>
Exit == /\ denied = "report" /\ sink # "full" /\ denied' = "failed"
        /\ holder' = IF holder = "denied" THEN "none" ELSE holder
        /\ state' = IF NoRollback \/ sink = "drained" THEN state ELSE "original"
        /\ UNCHANGED <<committed,sink>>
Begin == /\ ~committed /\ holder = "none" /\ holder' = "peer"
         /\ UNCHANGED <<denied,committed,state,sink>>
Commit == /\ holder = "peer" /\ holder' = "none" /\ committed' = TRUE /\ state' = "published"
          /\ UNCHANGED <<denied,sink>>
Done == committed /\ denied = "failed"
Next == /\ UNCHANGED delay
        /\ (Take \/ Deny \/ Resolve \/ Exit \/ Begin \/ Commit \/ (Done /\ UNCHANGED vars))
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Preserved == state = (IF committed THEN "published" ELSE "original")
Finished == <>Done
===============================================================================
