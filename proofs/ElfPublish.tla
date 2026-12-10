--------------------------- MODULE ElfPublish ---------------------------
EXTENDS Naturals, Sequences
W == {1, 2, 3}
VARIABLES stage, seen, installed, history
vars == <<stage, seen, installed, history>>
Init == /\ stage = [w \in W |-> "waiting"]
        /\ seen = [w \in W |-> <<>>] /\ installed = <<>> /\ history = <<>>
Active(w) == stage[w] \in {"locked","partial","closed"}
Lock(w) == /\ stage[w] = "waiting" /\ ~ \E v \in W : Active(v)
           /\ seen' = [seen EXCEPT ![w] = installed]
           /\ stage' = [stage EXCEPT ![w] = "locked"] /\ UNCHANGED <<installed,history>>
Advance(w, a, b) == /\ stage[w] = a /\ stage' = [stage EXCEPT ![w] = b]
                    /\ UNCHANGED <<installed,history,seen>>
Commit(w) == /\ stage[w] = "closed" /\ installed' = Append(seen[w],w)
             /\ history' = Append(history,w) /\ stage' = [stage EXCEPT ![w] = "done"]
             /\ UNCHANGED seen
Next == (\E w \in W : Lock(w) \/ Advance(w,"locked","partial") \/ Advance(w,"partial","closed")
                       \/ Commit(w) \/ (Active(w) /\ Advance(w,stage[w],"done")))
        \/ ((\A w \in W : stage[w] = "done") /\ UNCHANGED vars)
Exclusive == \A a,b \in W : Active(a) /\ Active(b) => a=b
Published == installed = history
=========================================================================
