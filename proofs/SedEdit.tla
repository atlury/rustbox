------------------------------ MODULE SedEdit ------------------------------
EXTENDS Sequences, FiniteSets
Writers == {1, 2}
VARIABLES phase, owner, primary, backup, snapshot, commits
vars == <<phase, owner, primary, backup, snapshot, commits>>

Init == /\ phase = [w \in Writers |-> "ready"]
        /\ owner = 0 /\ primary = <<>> /\ backup = <<>> /\ commits = <<>>
        /\ snapshot = [w \in Writers |-> <<>>]
Acquire(w) == /\ phase[w] = "ready" /\ owner = 0
              /\ owner' = w /\ phase' = [phase EXCEPT ![w] = "edit"]
              /\ snapshot' = [snapshot EXCEPT ![w] = primary]
              /\ UNCHANGED <<primary, backup, commits>>
Stage(w) == /\ phase[w] = "edit" /\ phase' = [phase EXCEPT ![w] = "staged"]
            /\ UNCHANGED <<owner, primary, backup, snapshot, commits>>
Save(w) == /\ phase[w] = "staged" /\ phase' = [phase EXCEPT ![w] = "backed"]
           /\ backup' = snapshot[w] /\ UNCHANGED <<owner, primary, snapshot, commits>>
Publish(w) == /\ phase[w] \in {"staged", "backed"}
              /\ primary' = Append(snapshot[w], w) /\ commits' = Append(commits, w)
              /\ owner' = 0 /\ phase' = [phase EXCEPT ![w] = "done"]
              /\ UNCHANGED <<backup, snapshot>>
Abort(w) == /\ phase[w] \in {"edit", "staged", "backed"}
            /\ owner' = 0 /\ phase' = [phase EXCEPT ![w] = "done"]
            /\ UNCHANGED <<primary, backup, snapshot, commits>>
Step(w) == Acquire(w) \/ Stage(w) \/ Save(w) \/ Publish(w) \/ Abort(w)
Done == \A w \in Writers : phase[w] = "done"
Next == (\E w \in Writers : Step(w)) \/ (Done /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ (\A w \in Writers : WF_vars(Step(w)))
Exclusive == \A w \in Writers : phase[w] \in {"edit","staged","backed"} => owner = w /\ snapshot[w] = primary
Serial == primary = commits
BackupPrefix == SubSeq(primary, 1, Len(backup)) = backup
Finishes == <>Done
=============================================================================
