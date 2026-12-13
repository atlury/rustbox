------------------------------- MODULE Xargs -------------------------------
EXTENDS Naturals, FiniteSets
Jobs == 1..4
VARIABLES pending, running, joined, fatal, done
vars == <<pending, running, joined, fatal, done>>
Init == /\ pending = Jobs /\ running = {} /\ joined = {}
        /\ fatal = FALSE /\ done = FALSE
Spawn(j) ==
    /\ ~fatal /\ j \in pending /\ Cardinality(running) < 2
    /\ pending' = pending \ {j} /\ running' = running \cup {j}
    /\ UNCHANGED <<joined, fatal, done>>
Reap(j) ==
    /\ j \in running
    /\ running' = running \ {j} /\ joined' = joined \cup {j}
    /\ fatal' \in {TRUE, fatal}
    /\ UNCHANGED <<pending, done>>
InputFailure ==
    /\ ~fatal /\ pending # {} /\ fatal' = TRUE
    /\ UNCHANGED <<running, pending, joined, done>>
Finish ==
    /\ (fatal \/ pending = {}) /\ running = {} /\ done' = TRUE
    /\ UNCHANGED <<running, pending, joined, fatal>>
Next == (\E j \in Jobs : Spawn(j) \/ Reap(j)) \/ InputFailure \/ Finish
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Partition ==
    /\ pending \cup running \cup joined = Jobs
    /\ pending \cap running = {} /\ pending \cap joined = {} /\ running \cap joined = {}
Bounded == Cardinality(running) <= 2
AllJoined == done => (running = {} /\ (fatal \/ joined = Jobs))
Drain == [][fatal => (fatal' /\ UNCHANGED pending)]_vars
Progress == <>done
============================================================================
