--------------------------- MODULE ArchiveSlots ---------------------------
EXTENDS Naturals, FiniteSets
\* Two concurrent regular-file publications share one destination and a
\* bounded sequence of temporary names. Creation is exclusive. Only these
\* writers can move or remove a newly created file. No crashes are modeled.
W == {"a", "b"}
Names == 1..2
VARIABLES pc, slot, owner, occupied, replace, old, dst
vars == <<pc, slot, owner, occupied, replace, old, dst>>
Init ==
    /\ occupied \in SUBSET Names
    /\ owner = [j \in Names |-> IF j \in occupied THEN "old" ELSE "free"]
    /\ pc = [w \in W |-> "try"]
    /\ slot = [w \in W |-> 1]
    /\ replace \in BOOLEAN
    /\ old \in {"old", "free"}
    /\ dst = old
Go(w, s) == pc' = [pc EXCEPT ![w] = s]
Try(w) ==
    /\ pc[w] = "try"
    /\ UNCHANGED dst
    /\ IF owner[slot[w]] = "free"
       THEN /\ Go(w,"write")
            /\ owner' = [owner EXCEPT ![slot[w]] = w]
            /\ UNCHANGED slot
       ELSE /\ UNCHANGED owner
            /\ IF slot[w] = 2 THEN Go(w,"failed") /\ UNCHANGED slot
               ELSE UNCHANGED pc /\ slot' = [slot EXCEPT ![w] = @ + 1]
Write(w) ==
    /\ pc[w] = "write"
    /\ Go(w,"rename") \/ Go(w,"clean")
    /\ UNCHANGED <<slot,owner,dst>>
Rename(w) ==
    /\ pc[w] = "rename"
    /\ UNCHANGED slot
    /\ \/ /\ replace \/ dst = "free"
          /\ Go(w,"done")
          /\ dst' = owner[slot[w]]
          /\ owner' = [owner EXCEPT ![slot[w]] = "free"]
       \/ /\ Go(w,"clean")
          /\ UNCHANGED <<dst,owner>>
Cleanup(w) ==
    /\ pc[w] = "clean"
    /\ Go(w,"failed")
    /\ UNCHANGED <<slot,dst>>
    /\ owner' = [owner EXCEPT ![slot[w]] = "free"] \/ UNCHANGED owner
Next ==
    /\ UNCHANGED <<occupied,replace,old>>
    /\ \E w \in W : Try(w) \/ Write(w) \/ Rename(w) \/ Cleanup(w)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Private == \A w \in W : pc[w] \in {"write","rename","clean"} => owner[slot[w]] = w
Untouched == \A j \in occupied : owner[j] = "old"
Winners == {w \in W : pc[w] = "done"}
Published == IF Winners = {} THEN dst = old ELSE dst \in Winners
Exclusive == ~replace => Cardinality(Winners) <= (IF old = "free" THEN 1 ELSE 0)
Progress == <>(\A w \in W : pc[w] \in {"done","failed"})
==========================================================================
