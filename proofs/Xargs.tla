------------------------------- MODULE Xargs -------------------------------
EXTENDS Naturals, FiniteSets
Jobs == 1..4
VARIABLES pending, running, joined, status, done
vars == <<pending, running, joined, status, done>>
Fatal == {1,124,125,126,127}
Init == /\ pending = Jobs /\ running = {} /\ joined = {}
        /\ status = 0 /\ done = FALSE
Spawn(j) ==
    /\ status \notin Fatal /\ j \in pending /\ Cardinality(running) < 2
    /\ pending' = pending \ {j} /\ running' = running \cup {j}
    /\ UNCHANGED <<joined, status, done>>
Reap(j, result) ==
    /\ j \in running
    /\ running' = running \ {j} /\ joined' = joined \cup {j}
    /\ status' = IF status \in Fatal \/ result = 0 THEN status ELSE result
    /\ UNCHANGED <<pending, done>>
InputOrLaunchFailure ==
    /\ status \notin Fatal /\ pending # {} /\ status' \in {1,126,127}
    /\ UNCHANGED <<running, pending, joined, done>>
Finish ==
    /\ (status \in Fatal \/ pending = {}) /\ running = {} /\ done' = TRUE
    /\ UNCHANGED <<running, pending, joined, status>>
Next == (\E j \in Jobs : Spawn(j) \/ (\E r \in {0,123,124,125} : Reap(j,r)))
        \/ InputOrLaunchFailure \/ Finish
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Partition ==
    /\ pending \cup running \cup joined = Jobs
    /\ pending \cap running = {} /\ pending \cap joined = {} /\ running \cap joined = {}
Bounded == Cardinality(running) <= 2
AllJoined == done => (running = {} /\ (status \in Fatal \/ joined = Jobs))
Drain == [][(status \in Fatal) => UNCHANGED <<status,pending>>]_vars
Sticky == [][status = 123 => status' # 0]_vars
Progress == <>done
============================================================================
