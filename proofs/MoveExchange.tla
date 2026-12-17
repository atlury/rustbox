---------------------------- MODULE MoveExchange -----------------------------
\* Two callers have pinned the same two parents. Exchange is one returning
\* kernel operation. A failure has no filesystem effect. Each output reader
\* eventually drains or closes its pipe. A peer can replace a parent once.
CONSTANTS Atomic, NoRollback, FinishClosed, Pinned
VARIABLES phase, committed, slots, peer, pipe, status
vars == <<phase,committed,slots,peer,pipe,status>>
Callers == {"a","b"}
Original == <<"left","right">>
Flip(pair) == <<pair[2],pair[1]>>

Init == /\ phase = [c \in Callers |-> "ready"]
        /\ committed = {} /\ slots = Original /\ peer = "initial"
        /\ pipe = [c \in Callers |-> "full"]
        /\ status = [c \in Callers |-> "running"]

Exchange(c) ==
    /\ phase[c] = "ready"
    /\ phase' = [phase EXCEPT ![c] = "write"]
    /\ committed' = committed \cup {c}
    /\ slots' = IF Atomic THEN Flip(slots) ELSE <<slots[2],slots[2]>>
    /\ peer' = IF ~Pinned /\ peer = "replacement" THEN "changed" ELSE peer
    /\ UNCHANGED <<pipe,status>>
Reject(c) ==
    /\ phase[c] = "ready"
    /\ phase' = [phase EXCEPT ![c] = "write"]
    /\ UNCHANGED <<committed,slots,peer,pipe,status>>
Resolve(c) ==
    /\ phase[c] = "write" /\ pipe[c] = "full"
    /\ \E result \in {"drained","closed"} : pipe' = [pipe EXCEPT ![c] = result]
    /\ UNCHANGED <<phase,committed,slots,peer,status>>
Exit(c) ==
    /\ phase[c] = "write" /\ pipe[c] # "full"
    /\ (FinishClosed \/ pipe[c] # "closed")
    /\ phase' = [phase EXCEPT ![c] = "done"]
    /\ status' = [status EXCEPT ![c] =
        IF c \in committed /\ pipe[c] = "drained" THEN "success" ELSE "failure"]
    /\ slots' = IF ~NoRollback /\ c \in committed /\ pipe[c] = "closed"
                THEN Flip(slots) ELSE slots
    /\ UNCHANGED <<committed,peer,pipe>>
Replace ==
    /\ peer = "initial" /\ peer' = "replacement"
    /\ UNCHANGED <<phase,committed,slots,pipe,status>>
Done == \A c \in Callers : phase[c] = "done"
Next == Replace \/ (Done /\ UNCHANGED vars) \/
        (\E c \in Callers : Exchange(c) \/ Reject(c) \/ Resolve(c) \/ Exit(c))
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Preserved ==
    /\ peer # "changed"
    /\ slots = IF committed = {} \/ committed = Callers THEN Original ELSE Flip(Original)
    /\ \A c \in Callers : phase[c] = "done" =>
           (status[c] = "success") = (c \in committed /\ pipe[c] = "drained")
Finished == <>Done
=============================================================================
