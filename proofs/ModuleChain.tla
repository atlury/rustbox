---------------------------- MODULE ModuleChain ----------------------------
EXTENDS Naturals
\* Two independent probes of the same three-level dependency chain. An
\* unload attempt can race any step, including a retry on an existing module.
Clients == {1, 2}
Levels == 1..3
VARIABLES loaded, next, attempts
vars == <<loaded, next, attempts>>
Init == /\ loaded = {}
        /\ next = [c \in Clients |-> 1]
        /\ attempts = Levels
Probe(c) ==
    LET d == next[c] IN
    /\ d \in Levels
    /\ UNCHANGED attempts
    /\ \/ /\ d = 1 \/ (d - 1) \in loaded
          /\ loaded' = loaded \cup {d}
          /\ next' = [next EXCEPT ![c] = d + 1]
       \/ /\ UNCHANGED loaded
          /\ next' = [next EXCEPT ![c] = 0]
Remove(d) ==
    /\ d \in attempts
    /\ attempts' = attempts \ {d}
    /\ UNCHANGED next
    /\ loaded' = IF (d + 1) \in loaded THEN loaded ELSE loaded \ {d}
Next == (\E c \in Clients : Probe(c)) \/ (\E d \in attempts : Remove(d))
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Closed == \A d \in loaded : 1..d \subseteq loaded
Held == [][\A d \in loaded : (d + 1) \in loaded => d \in loaded']_vars
Terminates == <> (attempts = {} /\ \A c \in Clients : next[c] \notin Levels)
============================================================================
