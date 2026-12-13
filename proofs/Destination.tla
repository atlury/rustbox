--------------------------- MODULE Destination ---------------------------
EXTENDS Naturals
\* Two operations share a target name. Each has a separate regular source.
\* A directory target denotes its child. Copy data writes are abstracted to
\* one step. A same-device move renames in a single step.
Ops == {"first", "second"}
VARIABLES kind, needsDir, move, phase, src, dst, writers
vars == <<kind, needsDir, move, phase, src, dst, writers>>
Init ==
    /\ kind \in {"missing", "regular", "directory"}
    /\ needsDir \in [Ops -> BOOLEAN]
    /\ move \in [Ops -> BOOLEAN]
    /\ phase = [i \in Ops |-> "lookup"]
    /\ src = Ops
    /\ dst = IF kind = "regular" THEN "old" ELSE "absent"
    /\ writers = {}

Lookup(i) ==
    /\ phase[i] = "lookup"
    /\ phase' = [phase EXCEPT ![i] =
           IF kind = "directory" \/ ~needsDir[i] THEN "ready" ELSE "rejected"]
    /\ UNCHANGED <<src, dst, writers>>

Fail(i) ==
    /\ phase[i] \in {"lookup", "ready"}
    /\ phase' = [phase EXCEPT ![i] = "failed"]
    /\ UNCHANGED <<src, dst, writers>>

Publish(i) ==
    /\ phase[i] = "ready"
    /\ dst' = i
    /\ writers' = writers \cup {i}
    /\ src' = IF move[i] THEN src \ {i} ELSE src
    /\ phase' = [phase EXCEPT ![i] = "done"]

Complete == \A i \in Ops : phase[i] \notin {"lookup", "ready"}
Next == /\ UNCHANGED <<kind, needsDir, move>>
        /\ (\E i \in Ops : Lookup(i) \/ Fail(i) \/ Publish(i))
           \/ (Complete /\ UNCHANGED <<phase, src, dst, writers>>)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
ValidWriter == \A i \in writers : needsDir[i] => kind = "directory"
PreserveSource == \A i \in Ops : (i \notin src) <=> (move[i] /\ phase[i] = "done")
PreserveTarget == IF writers = {}
                  THEN dst = IF kind = "regular" THEN "old" ELSE "absent"
                  ELSE dst \in writers
Terminates == <>Complete
==========================================================================
