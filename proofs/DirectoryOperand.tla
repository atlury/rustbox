--------------------------- MODULE DirectoryOperand --------------------------
EXTENDS Naturals
CONSTANTS Recheck, Guard, FinishError
VARIABLES caller, fault, seen, current, phase, result, remaining
vars == <<caller, fault, seen, current, phase, result, remaining>>
Kinds == {"missing", "file", "symlink", "empty", "nonempty"}
Dirs == {"empty", "nonempty"}

\* After preparation of a slash operand, a peer may leave any kind at
\* lookup and again at the kernel operation. No same-inode assumption.
Init ==
    /\ caller \in {"rm", "rm-d", "unlink"}
    /\ fault \in {"none", "lookup", "operation"}
    /\ seen \in Kinds /\ current \in Kinds /\ remaining = current
    /\ phase = "start" /\ result = "pending"

Inspect ==
    /\ phase = "start"
    /\ phase' = IF caller = "unlink" THEN "file"
                ELSE IF fault = "lookup" \/ seen = "missing" THEN "error"
                ELSE IF seen \in Dirs THEN IF caller = "rm-d" THEN "dir" ELSE "error"
                ELSE IF Recheck THEN "error" ELSE "file"
    /\ UNCHANGED <<result, remaining>>

Apply ==
    LET allowed == IF phase = "dir" THEN current = "empty"
                   ELSE ~Guard /\ current \in {"file", "symlink"}
        success == allowed /\ fault # "operation"
    IN /\ phase \in {"file", "dir"}
       /\ phase' = IF success THEN "done" ELSE "error"
       /\ result' = IF success THEN "removed" ELSE result
       /\ remaining' = IF success THEN "missing" ELSE current

Report ==
    /\ phase = "error" /\ FinishError
    /\ result' = "failed" /\ phase' = "done" /\ UNCHANGED remaining

Next == /\ UNCHANGED <<caller, fault, seen, current>>
        /\ (Inspect \/ Apply \/ Report \/ (phase = "done" /\ UNCHANGED vars))
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Preserved ==
    /\ (caller # "unlink" => phase # "file")
    /\ (phase = "done" =>
        IF caller = "rm-d" /\ seen \in Dirs /\ current = "empty" /\ fault = "none"
        THEN result = "removed" /\ remaining = "missing"
        ELSE result = "failed" /\ remaining = current)
Finished == <>(phase = "done")
=============================================================================
