--------------------------- MODULE WriterProgress -----------------------------
EXTENDS Naturals
\* Writer 1 drains, writer 2 fails. First=0 leaves the order unrestricted.
\* With a shared lock the second writer initially waits on that lock.
CONSTANTS DrainBeforeJoin, UnlockOnExit, ReturnOnWouldBlock
VARIABLES first, locked, waiting, released, sent, consumed, limit, accepted, failed, interrupts, nonblock
vars == <<first,locked,waiting,released,sent,consumed,limit,accepted,failed,interrupts,nonblock>>
Size == 3
Writers == {1,2}
Init == /\ first \in 0..2 /\ locked \in BOOLEAN /\ (locked => first # 0)
        /\ waiting = {} /\ released = {} /\ sent = 0 /\ consumed = 0
        /\ limit \in 0..(Size-1) /\ accepted = 0 /\ failed = FALSE
        /\ nonblock \in BOOLEAN
        /\ (nonblock => limit = 0 /\ first = (IF locked THEN 1 ELSE 2))
        /\ interrupts = Writers
Exited(i) == IF i = 1 THEN consumed = Size ELSE failed
Wait(i) == /\ i \notin waiting /\ waiting' = waiting \cup {i}
           /\ UNCHANGED <<released,sent,consumed,accepted,failed,interrupts>>
Release(i) == /\ waiting = Writers /\ i \notin released
              /\ (first = 0 \/ first = i \/ Exited(first))
              /\ (DrainBeforeJoin \/ i # 1 \/ sent = Size)
              /\ released' = released \cup {i}
              /\ UNCHANGED <<waiting,sent,consumed,accepted,failed,interrupts>>
HasLock(i) == ~locked \/ first = i \/ (UnlockOnExit /\ Exited(first))
Send == /\ HasLock(1) /\ 1 \in released /\ sent < Size /\ sent' \in (sent+1)..Size
        /\ UNCHANGED <<waiting,released,consumed,accepted,failed,interrupts>>
Read == /\ consumed < sent /\ consumed' \in (consumed+1)..sent
        /\ UNCHANGED <<waiting,released,sent,accepted,failed,interrupts>>
Write == /\ HasLock(2) /\ 2 \in released /\ ~failed
         /\ (~nonblock \/ ReturnOnWouldBlock)
         /\ IF accepted = limit THEN failed' = TRUE /\ UNCHANGED accepted
               ELSE accepted' \in (accepted+1)..limit /\ UNCHANGED failed
         /\ UNCHANGED <<waiting,released,sent,consumed,interrupts>>
Interrupt(i) == /\ i \in interrupts /\ HasLock(i) /\ i \in waiting
                /\ IF i = 1 THEN sent < Size ELSE ~failed
                /\ interrupts' = interrupts \ {i}
                /\ UNCHANGED <<waiting,released,sent,consumed,accepted,failed>>
Done == Exited(1) /\ Exited(2)
Next == /\ UNCHANGED <<first,locked,limit,nonblock>>
        /\ ((\E i \in Writers : Wait(i) \/ Release(i) \/ Interrupt(i))
             \/ Send \/ Read \/ Write \/ (Done /\ UNCHANGED vars))
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Preserved == /\ consumed <= sent /\ sent <= Size /\ (sent > 0 => 1 \in released)
             /\ accepted <= limit /\ limit < Size /\ (failed => accepted = limit)
             /\ (accepted > 0 \/ failed => 2 \in released)
             /\ (released # {} => waiting = Writers)
             /\ (first # 0 /\ ~Exited(first) => released \subseteq {first})
             /\ (nonblock => accepted = 0 /\ (~locked /\ ~failed => sent = 0))
Finished == <>Done
===============================================================================
