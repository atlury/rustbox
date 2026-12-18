--------------------------- MODULE LinkMetadata ------------------------------
\* One descriptor update sequence, ending before publication. The peer can
\* replace the name once after acquisition. Both links and the referent are
\* distinct. A returning metadata call either succeeds or reports failure.
CONSTANTS Pinned, NoFollow, RequireOwner, ReturnOnClose
VARIABLES phase, fault, entry, pin, times, owner, pipe, result
vars == <<phase,fault,entry,pin,times,owner,pipe,result>>

Init == /\ phase = "acquire" /\ fault \in {"pin","times","owner","none"}
        /\ entry = "original" /\ pin = "none"
        /\ times = "none" /\ owner = "none"
        /\ pipe = "full" /\ result = "pending"

Acquire == /\ phase = "acquire"
           /\ pin' = IF fault = "pin" THEN "none" ELSE entry
           /\ phase' = IF fault = "pin" THEN "report" ELSE "times"
           /\ UNCHANGED <<entry,times,owner,pipe,result>>
Peer == /\ pin # "none" /\ entry = "original" /\ entry' = "peer"
        /\ UNCHANGED <<phase,pin,times,owner,pipe,result>>
Target == IF ~NoFollow THEN "referent" ELSE IF Pinned THEN pin ELSE entry
Times == /\ phase = "times"
         /\ times' = IF fault = "times" THEN "none" ELSE Target
         /\ phase' = IF fault = "times" THEN "report" ELSE "owner"
         /\ UNCHANGED <<entry,pin,owner,pipe,result>>
Owner == /\ phase = "owner"
         /\ owner' = IF fault = "owner" THEN "none" ELSE Target
         /\ LET reject == fault = "owner" /\ RequireOwner IN
            /\ phase' = IF reject THEN "report" ELSE "close"
            /\ result' = IF reject THEN "pending" ELSE "success"
         /\ UNCHANGED <<entry,pin,times,pipe>>
Resolve == /\ phase = "report" /\ pipe = "full" /\ pipe' \in {"drained","closed"}
           /\ UNCHANGED <<phase,entry,pin,times,owner,result>>
Reject == /\ phase = "report" /\ (pipe = "drained" \/ (pipe = "closed" /\ ReturnOnClose))
          /\ result' = "failure" /\ phase' = "close"
          /\ UNCHANGED <<entry,pin,times,owner,pipe>>
Close == /\ phase = "close" /\ pin' = "none" /\ phase' = "done"
         /\ UNCHANGED <<entry,times,owner,pipe,result>>
Done == phase = "done"
Next == /\ UNCHANGED fault
        /\ (Acquire \/ Peer \/ Times \/ Owner \/ Resolve \/ Reject \/ Close
            \/ (Done /\ UNCHANGED vars))
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Preserved == /\ times \in {"none","original"} /\ owner \in {"none","original"}
             /\ (Done => /\ pin = "none"
                         /\ result = IF fault = "none" THEN "success" ELSE "failure"
                         /\ times = IF fault \in {"owner","none"} THEN "original" ELSE "none"
                         /\ owner = IF fault = "none" THEN "original" ELSE "none")
Finished == <>Done
=============================================================================
