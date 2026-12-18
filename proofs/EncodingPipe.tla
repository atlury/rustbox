------------------------- MODULE EncodingPipe -------------------------
EXTENDS Naturals
CONSTANT RespondEarly, ReturnError
VARIABLES quantum, sent, received, pending, emitted, closed, done, failed
vars == <<quantum,sent,received,pending,emitted,closed,done,failed>>

\* All group sizes used by the fixed-width encoders and decoders.
\* Base58 requires a complete input and is outside this protocol.
Init == /\ quantum \in {1,2,3,4,5,8}
        /\ sent = 0 /\ received = 0 /\ pending = 0 /\ emitted = 0
        /\ closed = FALSE /\ done = FALSE /\ failed = FALSE

\* The producer waits for the first reply before sending the second
\* group. Only after both replies does it close the input.
Send == /\ ~failed /\ emitted < 2 /\ sent < (emitted+1)*quantum
        /\ sent' \in (sent+1)..((emitted+1)*quantum)
        /\ UNCHANGED <<quantum,received,pending,emitted,closed,done,failed>>
Close == /\ emitted = 2 /\ ~closed /\ closed' = TRUE
         /\ UNCHANGED <<quantum,sent,received,pending,emitted,done,failed>>

Read == /\ ~failed /\ received < sent
        /\ \E n \in 1..(sent-received):
             /\ received' = received + n /\ pending' = pending+n
        /\ UNCHANGED <<quantum,sent,emitted,closed,done,failed>>

\* An available group either reaches a serviced sink or the write fails.
Write == /\ ~failed /\ pending = quantum /\ (RespondEarly \/ closed)
         /\ \/ /\ emitted' = emitted+1 /\ pending' = 0 /\ UNCHANGED failed
            \/ /\ failed' = TRUE /\ UNCHANGED <<emitted,pending>>
         /\ UNCHANGED <<quantum,sent,received,closed,done>>
Finish == /\ ~done /\ (closed \/ (failed /\ ReturnError))
          /\ done' = TRUE
          /\ UNCHANGED <<quantum,sent,received,pending,emitted,closed,failed>>
Next == Send \/ Read \/ Write \/ Close \/ Finish \/ (done /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Conservation == /\ pending <= quantum /\ received = quantum*emitted + pending
                /\ received <= sent /\ sent <= 2*quantum
                /\ (done => failed \/ emitted = 2)
Responds == <>done
=======================================================================
