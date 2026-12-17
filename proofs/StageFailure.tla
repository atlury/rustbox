---------------------------- MODULE StageFailure -----------------------------
\* One regular-file failure, one peer replacing the final name and a
\* diagnostic pipe. The staging name is private. Unlink and close return.
CONSTANTS CleanupSibling, ReportOperand, ReturnOnClose
VARIABLES phase, point, handles, sibling, final, peer, pipe, message, status, prior
vars == <<phase,point,handles,sibling,final,peer,pipe,message,status,prior>>

Init == /\ point \in {"open","clone","write","close"}
        /\ phase = "fault" /\ sibling = (point # "open")
        /\ handles = IF point \in {"open","close"} THEN {"in"} ELSE {"in","out"}
        /\ prior \in {"absent","original"} /\ final = prior /\ peer = FALSE
        /\ pipe = "full" /\ message = "none" /\ status = "running"

Close == /\ phase = "fault" /\ handles # {}
         /\ handles' = IF "out" \in handles THEN {"in"} ELSE {}
         /\ UNCHANGED <<phase,point,sibling,final,peer,pipe,message,status>>
Report == /\ phase = "fault" /\ handles = {} /\ phase' = "report"
          /\ UNCHANGED <<point,handles,sibling,final,peer,pipe,message,status>>
Publish == /\ ~peer /\ peer' = TRUE /\ final' = "peer"
           /\ UNCHANGED <<phase,point,handles,sibling,pipe,message,status>>
Resolve == /\ pipe = "full" /\ phase = "report"
           /\ pipe' \in {"drained","closed"}
           /\ UNCHANGED <<phase,point,handles,sibling,final,peer,message,status>>
Respond == /\ phase = "report" /\ pipe # "full"
           /\ (pipe # "closed" \/ ReturnOnClose)
           /\ message' = IF pipe = "closed" THEN "none"
                          ELSE IF ReportOperand THEN "requested" ELSE "private"
           /\ phase' = "cleanup"
           /\ UNCHANGED <<point,handles,sibling,final,peer,pipe,status>>
Cleanup == /\ phase = "cleanup" /\ phase' = "done" /\ status' = "failure"
           /\ final' = IF CleanupSibling \/ ~sibling THEN final ELSE "absent"
           /\ sibling' = FALSE
           /\ UNCHANGED <<point,handles,peer,pipe,message>>
Done == peer /\ phase = "done"
Next == /\ UNCHANGED prior
        /\ (Close \/ Report \/ Publish \/ Resolve \/ Respond \/ Cleanup \/ (Done /\ UNCHANGED vars))
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Preserved == /\ (final = IF peer THEN "peer" ELSE prior)
             /\ (phase # "fault" => handles = {})
             /\ (phase = "done" => /\ status = "failure" /\ ~sibling
                                  /\ message = IF pipe = "closed" THEN "none" ELSE "requested")
Finished == <>Done
=============================================================================
