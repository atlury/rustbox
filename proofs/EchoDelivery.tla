------------------------- MODULE EchoDelivery -------------------------
EXTENDS Naturals, Sequences
CONSTANTS OwnBuffer, ReturnError
VARIABLES phase, output
vars == <<phase,output>>
Jobs == {1,2}
\* Two private answers include a zero byte, a separator and a newline.
Answer(i) == IF i = 1 THEN <<65,0,66>> ELSE <<45,110,32,10>>
Init == /\ phase = [i \in Jobs |-> "data"]
        /\ output = [i \in Jobs |-> <<>>]
Publish(i) ==
    /\ phase[i] = "data"
    /\ LET start == Len(output[i])+1
           src == IF OwnBuffer THEN i ELSE 3-i
       IN /\ \E last \in start..Len(Answer(i)):
              /\ output' = [output EXCEPT ![i] = @ \o SubSeq(Answer(src),start,last)]
              /\ phase' = [phase EXCEPT ![i] = IF last = Len(Answer(i)) THEN "ok" ELSE "data"]
Fail(i) ==
    /\ phase[i] = "data"
    /\ UNCHANGED output
    /\ phase' \in {[phase EXCEPT ![i] = "diagnostic"], [phase EXCEPT ![i] = "signal"]}
Report(i) ==
    /\ phase[i] = "diagnostic" /\ ReturnError
    /\ UNCHANGED output
    /\ phase' \in {[phase EXCEPT ![i] = "reported"], [phase EXCEPT ![i] = "lost"]}
Done == \A i \in Jobs: phase[i] \in {"ok","signal","reported","lost"}
Next == (\E i \in Jobs: Publish(i) \/ Fail(i) \/ Report(i)) \/ (Done /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Preserved == \A i \in Jobs:
    /\ output[i] = SubSeq(Answer(i),1,Len(output[i]))
    /\ (phase[i] = "ok" <=> output[i] = Answer(i))
Finishes == <>Done
=======================================================================
