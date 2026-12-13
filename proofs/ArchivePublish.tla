------------------------- MODULE ArchivePublish -------------------------
EXTENDS Naturals
\* Two distinct inputs and private temporary files, one shared output name.
\* Model the atomic rename and the choice to retain or remove each input.
W == {"a", "b"}
VARIABLES pc, dst, original, replace, source
vars == <<pc, dst, original, replace, source>>
Init ==
    /\ pc = [i \in W |-> "write"]
    /\ original \in {"absent", "old"}
    /\ dst = original
    /\ replace \in BOOLEAN
    /\ source = W
Advance(i, next) == pc' = [pc EXCEPT ![i] = next]
Stage(i, next) ==
    /\ Advance(i, next)
    /\ UNCHANGED <<dst, source>>
Step(i) ==
    /\ UNCHANGED <<original, replace>>
    /\ \/ /\ pc[i] \in {"write","close","metadata","rename"}
          /\ Stage(i, "failed")
       \/ /\ pc[i] = "write"
          /\ Stage(i, "close")
       \/ /\ pc[i] = "close"
          /\ Stage(i, "metadata")
       \/ /\ pc[i] = "metadata"
          /\ Stage(i, "rename")
       \/ /\ pc[i] = "rename"
          /\ replace \/ dst = "absent"
          /\ dst' = i
          /\ Advance(i, "published")
          /\ UNCHANGED source
       \/ /\ pc[i] = "published"
          /\ source' \in {source, source \ {i}}
          /\ Advance(i, "done")
          /\ UNCHANGED dst
Next == \E i \in W : Step(i)
Finished == \A i \in W : pc[i] \in {"done","failed"}
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Winners == {i \in W : pc[i] \in {"published","done"}}
Complete == IF Winners = {} THEN dst = original ELSE dst \in Winners
NoClobber == ~replace => IF original = "old" THEN Winners = {}
                        ELSE Winners # W
Retained == \A i \in W : i \notin source => pc[i] = "done"
Progress == <>Finished
========================================================================
