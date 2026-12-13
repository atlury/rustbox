---------------------------- MODULE M4Capture ----------------------------
EXTENDS Naturals
(* The child has more bytes to write than fit in the pipe. A parent that
   waits before draining would deadlock in the full-pipe state. *)
Capacity == 2
Payload == 5
VARIABLES sent, read, closed, failed, waiting, joined
vars == <<sent, read, closed, failed, waiting, joined>>
Init == /\ sent = 0 /\ read = 0 /\ closed = FALSE /\ failed = FALSE /\ waiting = FALSE /\ joined = FALSE
Write == /\ ~closed /\ ~failed /\ sent < Payload /\ sent - read < Capacity
         /\ sent' = sent + 1 /\ UNCHANGED <<read,closed,failed,waiting,joined>>
Read == /\ ~waiting /\ read < sent /\ read' = read + 1
        /\ UNCHANGED <<sent,closed,failed,waiting,joined>>
Close == /\ ~closed /\ (sent = Payload \/ failed) /\ closed' = TRUE
         /\ UNCHANGED <<sent,read,failed,waiting,joined>>
Eof == /\ ~waiting /\ closed /\ read = sent /\ waiting' = TRUE
       /\ UNCHANGED <<sent,read,closed,failed,joined>>
ReadError == /\ ~waiting /\ failed' = TRUE /\ waiting' = TRUE
             /\ UNCHANGED <<sent,read,closed,joined>>
Reap == /\ waiting /\ closed /\ ~joined /\ joined' = TRUE
        /\ UNCHANGED <<sent,read,closed,failed,waiting>>
Next == Write \/ Read \/ Close \/ Eof \/ ReadError \/ Reap \/ (joined /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Bound == read <= sent /\ sent <= Payload /\ sent - read <= Capacity
Drained == (waiting /\ ~failed) => (closed /\ read = Payload)
Reaped == joined => (closed /\ waiting)
Progress == <>joined
=========================================================================
