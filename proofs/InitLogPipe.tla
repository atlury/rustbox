--------------------------- MODULE InitLogPipe ---------------------------
EXTENDS Naturals
\* A removed producer can still write until it exits. Its logger drains
\* to EOF before PID 1 reaps it. No new attachments or failed closes.
VARIABLES active, producer, sent, read, logger, rd, wr, remembered, closes
vars == <<active, producer, sent, read, logger, rd, wr, remembered, closes>>
Init == /\ active = TRUE /\ producer = TRUE /\ sent = 0 /\ read = 0 /\ logger = "live"
        /\ rd = TRUE /\ wr = TRUE /\ remembered = TRUE /\ closes = 0
Reload == /\ active /\ active' = FALSE
          /\ UNCHANGED <<producer, sent, read, logger, rd, wr, remembered, closes>>
Write == /\ producer /\ sent < 2 /\ sent' = sent + 1
         /\ UNCHANGED <<active, producer, read, logger, rd, wr, remembered, closes>>
Exit == /\ ~active /\ producer /\ producer' = FALSE
        /\ UNCHANGED <<active, sent, read, logger, rd, wr, remembered, closes>>
Drain == /\ logger = "live" /\ read < sent /\ read' = read + 1
         /\ UNCHANGED <<active, producer, sent, logger, rd, wr, remembered, closes>>
End == /\ logger = "live" /\ ~producer /\ ~wr /\ read = sent
       /\ logger' = "exited"
       /\ UNCHANGED <<active, producer, sent, read, rd, wr, remembered, closes>>
Reap == /\ logger = "exited" /\ logger' = "reaped"
        /\ UNCHANGED <<active, producer, sent, read, rd, wr, remembered, closes>>
\* Repeated scans can occur on any service exit. Remembered models the
\* writer slot, independently of the descriptor's lifetime.
Prune == /\ ~active /\ rd
         /\ closes' = IF remembered THEN closes + 1 ELSE closes
         /\ wr' = FALSE /\ remembered' = FALSE
         /\ rd' = (logger # "reaped")
         /\ UNCHANGED <<active, producer, sent, read, logger>>
Next == Reload \/ Write \/ Exit \/ Drain \/ End \/ Reap \/ Prune \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars /\ WF_vars(Exit) /\ WF_vars(Drain) /\ WF_vars(End)
        /\ WF_vars(Reap) /\ WF_vars(Prune)
Once == closes <= 1
Lifetime == (active => wr) /\ (logger # "reaped" => rd)
Delivered == logger # "live" => (~wr /\ ~producer /\ read = sent)
Released == ~active ~> (~rd /\ ~wr /\ logger = "reaped")
==========================================================================
