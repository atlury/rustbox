----------------------------- MODULE FlockWait -----------------------------
EXTENDS Naturals
\* Two exclusive commands, finite timeouts and an optional preexisting owner.
\* The initial attempt is unconditional, even with a zero timeout.
VARIABLES clock, limit, owner, phase, entered
vars == <<clock, limit, owner, phase, entered>>
Jobs == 1..2
Init == /\ clock = 0 /\ limit \in [Jobs -> 0..2] /\ owner \in {0,3}
        /\ phase = [i \in Jobs |-> "first"] /\ entered = {}
Tick == /\ clock < 2 /\ clock' = clock + 1
        /\ UNCHANGED <<limit, owner, phase, entered>>
Release == /\ owner = 3 /\ owner' = 0
           /\ UNCHANGED <<clock, limit, phase, entered>>
Attempt(i) ==
    /\ phase[i] \in {"first", "retry"}
    /\ IF phase[i] = "retry" /\ clock >= limit[i] THEN
          /\ phase' = [phase EXCEPT ![i] = "expired"]
          /\ UNCHANGED owner
       ELSE IF owner = 0 THEN
          /\ owner' = i
          /\ phase' = [phase EXCEPT ![i] = "held"]
       ELSE
          /\ phase' = [phase EXCEPT ![i] = "retry"]
          /\ UNCHANGED owner
    /\ UNCHANGED <<clock, limit, entered>>
Start(i) == /\ phase[i] = "held"
            /\ phase' = [phase EXCEPT ![i] = "running"]
            /\ entered' = entered \cup {i}
            /\ UNCHANGED <<clock, limit, owner>>
Finish(i) == /\ phase[i] = "running"
             /\ phase' = [phase EXCEPT ![i] = "done"]
             /\ owner' = 0
             /\ UNCHANGED <<clock, limit, entered>>
Step(i) == Attempt(i) \/ Start(i) \/ Finish(i)
Next == Tick \/ Release \/ (\E i \in Jobs : Step(i))
Spec == Init /\ [][Next]_vars /\ WF_vars(Tick) /\ (\A i \in Jobs : WF_vars(Step(i)))
Exclusive == \A i \in Jobs : phase[i] \in {"held","running"} => owner = i
NoLateExec == \A i \in Jobs : phase[i] = "expired" => i \notin entered
Progress == <> (\A i \in Jobs : phase[i] \in {"done","expired"})
=============================================================================
