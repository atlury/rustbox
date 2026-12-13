--------------------------- MODULE ModuleOrder ---------------------------
EXTENDS Naturals, FiniteSets
\* Two clients request the same module with different valid sibling orders.
\* One step models an atomic successful insertion (including already present),
\* or a failure that ends this client's work without rolling back providers.
Clients == {1,2}
Order == << <<"d","b","c","a">>, <<"d","c","b","a">> >>
Needs(m) == CASE m = "a" -> {"b","c"}
              [] m \in {"b","c"} -> {"d"}
              [] OTHER -> {}
VARIABLES next, loaded, failed
vars == <<next, loaded, failed>>
Init == /\ next = [i \in Clients |-> 1]
        /\ loaded = {}
        /\ failed = {}
Step(i) ==
    /\ next[i] <= 4 /\ i \notin failed
    /\ \/ /\ loaded' = loaded \cup {Order[i][next[i]]}
          /\ next' = [next EXCEPT ![i] = @+1]
          /\ UNCHANGED failed
       \/ /\ failed' = failed \cup {i}
          /\ UNCHANGED <<next, loaded>>
Done == \A i \in Clients : next[i]=5 \/ i \in failed
Next == (\E i \in Clients : Step(i)) \/ (Done /\ UNCHANGED vars)
Closed == \A m \in loaded : Needs(m) \subseteq loaded
Success == \A i \in Clients : next[i]=5 => Cardinality(loaded)=4
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Terminates == <>Done
=============================================================================
