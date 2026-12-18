---------------------------- MODULE StageFailure -----------------------------
\* One regular-file failure, one peer replacing the final name and a
\* diagnostic pipe. The staging name is private. Unlink and close return.
CONSTANTS CleanupSibling, ReportOperand, ReturnOnClose, RequireTimes
VARIABLES phase, point, handles, sibling, final, peer, pipe, message, status, prior, source
vars == <<phase,point,handles,sibling,final,peer,pipe,message,status,prior,source>>

Init == /\ point \in {"open","clone","write","close","times"}
        /\ phase = "fault" /\ sibling = (point # "open")
        /\ source = TRUE
        /\ handles = IF point = "times" THEN {} ELSE IF point \in {"open","close"} THEN {"in"} ELSE {"in","out"}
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
Cleanup == /\ phase = "cleanup" /\ phase' = "done"
           /\ LET unsafe == point = "times" /\ ~RequireTimes IN
              /\ status' = IF unsafe THEN "success" ELSE "failure"
              /\ source' = ~unsafe
              /\ final' = IF unsafe THEN "incomplete"
                          ELSE IF CleanupSibling \/ ~sibling THEN final ELSE "absent"
           /\ sibling' = FALSE
           /\ UNCHANGED <<point,handles,peer,pipe,message>>
Done == peer /\ phase = "done"
Next == /\ (prior' = prior)
        /\ ((UNCHANGED source /\ (Close \/ Report \/ Publish \/ Resolve \/ Respond))
            \/ Cleanup \/ (Done /\ UNCHANGED vars))
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Preserved == /\ source
             /\ (final = IF peer THEN "peer" ELSE prior)
             /\ (phase # "fault" => handles = {})
             /\ (phase = "done" => /\ status = "failure" /\ ~sibling
                                  /\ message = IF pipe = "closed" THEN "none" ELSE "requested")
Finished == <>Done
=============================================================================
