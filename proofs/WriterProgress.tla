--------------------------- MODULE WriterProgress -----------------------------
EXTENDS Naturals
\* Independent sinks. Caller 1 must wait for the consumer to remove the
\* initial padding. Caller 2 receives a terminal error after a proper prefix.
CONSTANT DrainBeforeJoin
VARIABLES blocked, pad, sent, consumed, limit, accepted, failed, interrupts
vars == <<blocked, pad, sent, consumed, limit, accepted, failed, interrupts>>
Size == 3
Init == /\ blocked = FALSE /\ pad = TRUE /\ sent = 0 /\ consumed = 0
        /\ limit \in 0..(Size-1) /\ accepted = 0 /\ failed = FALSE
        /\ interrupts = {1,2}
Wait == /\ pad /\ ~blocked /\ blocked' = TRUE
        /\ UNCHANGED <<pad,sent,consumed,limit,accepted,failed,interrupts>>
Release == /\ blocked /\ pad /\ (DrainBeforeJoin \/ sent = Size)
           /\ pad' = FALSE
           /\ UNCHANGED <<blocked,sent,consumed,limit,accepted,failed,interrupts>>
Send == /\ ~pad /\ sent < Size /\ sent' \in (sent+1)..Size
        /\ UNCHANGED <<blocked,pad,consumed,limit,accepted,failed,interrupts>>
Read == /\ consumed < sent /\ consumed' \in (consumed+1)..sent
        /\ UNCHANGED <<blocked,pad,sent,limit,accepted,failed,interrupts>>
Write == /\ ~failed
         /\ IF accepted = limit THEN failed' = TRUE /\ UNCHANGED accepted
               ELSE accepted' \in (accepted+1)..limit /\ UNCHANGED failed
         /\ UNCHANGED <<blocked,pad,sent,consumed,limit,interrupts>>
Interrupt == /\ \E i \in interrupts :
                  /\ IF i = 1 THEN sent < Size ELSE ~failed
                  /\ interrupts' = interrupts \ {i}
             /\ UNCHANGED <<blocked,pad,sent,consumed,limit,accepted,failed>>
Done == consumed = Size /\ failed
Next == Wait \/ Release \/ Send \/ Read \/ Write \/ Interrupt \/ (Done /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Preserved == /\ consumed <= sent /\ sent <= Size /\ (pad => sent = 0)
             /\ accepted <= limit /\ limit < Size /\ (failed => accepted = limit)
Finished == <>Done
===============================================================================
