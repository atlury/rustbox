------------------------- MODULE ArchiveWorkers -------------------------
EXTENDS Naturals, Sequences
\* A two-worker batch may finish in either order. The parent joins in
\* input order and writes only to its staged file until both batches finish.
VARIABLES state, joined, staged, phase, dst, source
v == <<state, joined, staged, phase, dst, source>>
N == 4
Indices == 1..N
Init ==
    /\ state = [i \in Indices |-> "idle"]
    /\ joined = 0
    /\ staged = <<>>
    /\ phase = "run"
    /\ dst = <<0>>
    /\ source = TRUE
Worker(i) ==
    /\ phase = "run"
    /\ i <= 2 * (joined \div 2 + 1)
    /\ state[i] = "idle"
    /\ \E result \in {"ready", "failed"} : state' = [state EXCEPT ![i] = result]
    /\ UNCHANGED <<joined, staged, phase, dst, source>>
Join ==
    /\ phase = "run"
    /\ joined < N
    /\ state[joined+1] = "ready"
    /\ joined' = joined + 1
    /\ staged' = Append(staged,joined+1)
    /\ UNCHANGED <<state, phase, dst, source>>
Abort ==
    /\ phase = "run"
    /\ phase' = "aborted"
    /\ staged' = <<>>
    /\ UNCHANGED <<state, joined, dst, source>>
Publish ==
    /\ phase = "run"
    /\ joined = N
    /\ dst' = staged
    /\ phase' = "published"
    /\ UNCHANGED <<state, joined, staged, source>>
Close ==
    /\ phase = "published"
    /\ phase' = "done"
    /\ source' \in BOOLEAN
    /\ UNCHANGED <<state, joined, staged, dst>>
Next == (\E i \in Indices : Worker(i)) \/ Join \/ Abort \/ Publish \/ Close
Spec == Init /\ [][Next]_v /\ WF_v(Next)
Order == staged = [i \in 1..Len(staged) |-> i]
Complete == IF phase \in {"done","published"} THEN dst = <<1,2,3,4>> ELSE dst = <<0>>
Preserve == ~source => phase = "done"
NoLostFailure == (\E i \in Indices : state[i] = "failed") => dst = <<0>> /\ source
Progress == <>(phase \in {"aborted","done"})
=========================================================================
