---------------------------- MODULE PatchBatch ----------------------------
EXTENDS Naturals, FiniteSets
\* Writers acquire the same two parent directories in inode order.
\* A write failure after a rename can leave a prefix installed.
W == {1,2}
VARIABLES phase, first, second, valid
vars == <<phase, first, second, valid>>
Init == /\ phase = [w \in W |-> 0]
        /\ first = 0 /\ second = 0 /\ valid \in [W -> BOOLEAN]
Holds(w,d) == phase[w] >= d /\ phase[w] < 5
Acquire(w,d) == /\ phase[w] = d - 1
                /\ \A v \in W : ~Holds(v,d)
                /\ phase' = [phase EXCEPT ![w] = d]
                /\ UNCHANGED <<first,second,valid>>
Check(w) == /\ phase[w] = 2 /\ valid[w] /\ first = 0 /\ second = 0
            /\ phase' = [phase EXCEPT ![w] = 3]
            /\ UNCHANGED <<first,second,valid>>
Publish(w) == /\ phase[w] = 3 /\ first' = w
              /\ phase' = [phase EXCEPT ![w] = 4]
              /\ UNCHANGED <<second,valid>>
Finish(w) == /\ phase[w] = 4 /\ second' = w
             /\ phase' = [phase EXCEPT ![w] = 5]
             /\ UNCHANGED <<first,valid>>
Stop(w) == /\ phase[w] < 5 /\ phase' = [phase EXCEPT ![w] = 5]
           /\ UNCHANGED <<first,second,valid>>
Step(w) == Acquire(w,1) \/ Acquire(w,2) \/ Check(w) \/ Publish(w) \/ Finish(w) \/ Stop(w)
Next == \E w \in W : Step(w)
Spec == Init /\ [][Next]_vars /\ (\A w \in W : WF_vars(Step(w)))
Exclusive == \A d \in 1..2 : Cardinality({w \in W : Holds(w,d)}) <= 1
NoInvalid == \A w \in W : (first = w \/ second = w) => valid[w]
Ordered == second = 0 \/ first = second
Progress == <> (\A w \in W : phase[w] = 5)
============================================================================
