--------------------------- MODULE InitNotify --------------------------
EXTENDS Naturals, Sequences
\* One daemon receives a rejected combined MAINPID+READY followed by
\* two valid READYs. Reception and dispatch can interleave with a
\* separate oneshot's pipe and deadline. Both services stay live.
VARIABLES rx, tx, pending, ready, starts, pipe, armed, failed
vars == <<rx, tx, pending, ready, starts, pipe, armed, failed>>
Init == /\ rx = 0 /\ tx = 0 /\ pending = <<>>
        /\ ready = FALSE /\ starts = 0 /\ pipe = TRUE /\ armed = TRUE /\ failed = FALSE
Receive == /\ rx < 3 /\ rx' = rx+1
           /\ pending' = Append(pending, TRUE)
           /\ UNCHANGED <<tx, ready, starts, pipe, armed, failed>>
Dispatch == /\ tx < rx /\ tx' = tx+1
            /\ LET accept == tx # 0 /\ Head(pending) /\ ~ready
               IN /\ ready' = (ready \/ accept)
                  /\ starts' = IF accept THEN starts+1 ELSE starts
            /\ pending' = Tail(pending)
            /\ UNCHANGED <<rx, pipe, armed, failed>>
Newline == /\ pipe /\ pipe' = FALSE /\ armed' = armed
           /\ UNCHANGED <<rx, tx, pending, ready, starts, failed>>
Timeout == /\ armed /\ failed' = TRUE /\ armed' = FALSE /\ pipe' = FALSE
           /\ UNCHANGED <<rx, tx, pending, ready, starts>>
Next == Receive \/ Dispatch \/ Newline \/ Timeout \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars /\ WF_vars(Receive) /\ WF_vars(Dispatch) /\ WF_vars(Timeout)
Rejected == tx < 2 => ~ready
Once == starts <= 1
Deadline == armed = ~failed
Progress == <>(ready /\ failed /\ tx = 3)
==========================================================================
