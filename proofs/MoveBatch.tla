----------------------------- MODULE MoveBatch ------------------------------
\* Two regular sources and distinct destination names. Both parents were
\* pinned before the first step. The peer can replace either or both once.
\* A prompt is eventually answered and a write returns success or error.
CONSTANTS RenameLocal, Pinned, KeepFailed, ReturnOnError
VARIABLES pending, answer, local, foreign, stage, replaced, peer, status
vars == <<pending,answer,local,foreign,stage,replaced,peer,status>>
Participants == {"local","foreign"}
Parents == {"source","destination"}

Init == /\ pending = Participants
        /\ answer = "waiting" /\ local = "source"
        /\ foreign = "source" /\ stage = "none"
        /\ replaced = {} /\ peer = "intact" /\ status = "running"

Replace(p) ==
    /\ p \notin replaced /\ replaced' = replaced \cup {p}
    /\ UNCHANGED <<pending,answer,local,foreign,stage,peer,status>>

\* Choose operand order once. Finish the chosen operand before the next.
Prompt ==
    /\ "local" \in pending /\ answer = "waiting" /\ stage = "none"
    /\ answer' \in {"yes","no"}
    /\ UNCHANGED <<pending,local,foreign,stage,replaced,peer,status>>

Rename ==
    /\ "local" \in pending /\ answer # "waiting"
    /\ pending' = pending \ {"local"}
    /\ local' = IF answer = "no" THEN "source"
                ELSE IF RenameLocal THEN "original inode" ELSE "new inode"
    /\ peer' = IF ~Pinned /\ answer = "yes" /\ replaced # {} THEN "changed" ELSE peer
    /\ UNCHANGED <<answer,foreign,stage,replaced,status>>

Copy ==
    /\ "foreign" \in pending /\ stage = "none"
    /\ ("local" \notin pending \/ answer = "waiting")
    /\ stage' \in {"ready","failed","refused"}
    /\ UNCHANGED <<pending,answer,local,foreign,replaced,peer,status>>

Publish ==
    /\ "foreign" \in pending /\ stage # "none"
    /\ (ReturnOnError \/ stage # "failed")
    /\ pending' = pending \ {"foreign"}
    /\ foreign' = IF stage = "ready" THEN "published"
                  ELSE IF KeepFailed THEN "source" ELSE "lost"
    /\ peer' = IF ~Pinned /\ stage = "ready" /\ "destination" \in replaced
               THEN "changed" ELSE peer
    /\ stage' = "none"
    /\ UNCHANGED <<answer,local,replaced,status>>

Exit ==
    /\ pending = {} /\ status = "running"
    /\ status' = IF answer = "yes" /\ foreign = "published" THEN "success" ELSE "error"
    /\ UNCHANGED <<pending,answer,local,foreign,stage,replaced,peer>>

Done == status # "running"
Next == Prompt \/ Rename \/ Copy \/ Publish \/ Exit \/ (\E p \in Parents : Replace(p))
        \/ (Done /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Preserved ==
    /\ peer = "intact"
    /\ local = IF "local" \in pending \/ answer # "yes" THEN "source" ELSE "original inode"
    /\ foreign # "lost"
    /\ Done => /\ pending = {} /\ stage = "none"
               /\ (status = "success") = (local = "original inode" /\ foreign = "published")
Finished == <>Done
=============================================================================
