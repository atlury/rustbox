------------------------- MODULE EncodingPipe -------------------------
EXTENDS Naturals
CONSTANT Quantum
VARIABLES sent, received, pending, emitted, closed, done
vars == <<sent, received, pending, emitted, closed, done>>

Init == /\ sent = 0 /\ received = 0 /\ pending = 0 /\ emitted = 0
        /\ closed = FALSE /\ done = FALSE
Send == /\ sent < Quantum
        /\ sent' \in (sent + 1)..Quantum
        /\ UNCHANGED <<received, pending, emitted, closed, done>>

\* A writer can wait for the first complete output group before closing stdin.
Close == /\ emitted = 1 /\ ~closed /\ closed' = TRUE
         /\ UNCHANGED <<sent, received, pending, emitted, done>>

\* One successful read returns any positive prefix currently available.
Read == /\ received < sent
        /\ \E n \in 1..(sent-received):
             /\ received' = received + n
             /\ pending' = (pending+n) % Quantum
             /\ emitted' = emitted + ((pending+n) \div Quantum)
        /\ UNCHANGED <<sent, closed, done>>
Finish == /\ closed /\ received = sent /\ ~done /\ done' = TRUE
          /\ UNCHANGED <<sent, received, pending, emitted, closed>>
Next == Send \/ Read \/ Close \/ Finish
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Conservation == /\ pending < Quantum /\ received = Quantum*emitted + pending
                /\ received <= sent
Responds == <>done
=======================================================================
