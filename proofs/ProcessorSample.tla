-------------------------- MODULE ProcessorSample --------------------------
EXTENDS Naturals, Sequences
CONSTANTS KeepSample, ReturnError
VARIABLES live, changed, sample, output, status
vars == <<live,changed,sample,output,status>>
Callers == {1,2}
\* Model the point at which the selected count is available. Zero means
\* lookup failed. Each caller owns its result, stream and exit status.
Counts == 0..2
Init == /\ live \in Counts /\ changed = FALSE
        /\ sample = [i \in Callers |-> 3]
        /\ output = [i \in Callers |-> <<>>]
        /\ status = [i \in Callers |-> "new"]
Change == /\ ~changed /\ changed' = TRUE /\ live' \in Counts \ {live}
          /\ UNCHANGED <<sample,output,status>>
Observe(i) == /\ status[i] = "new"
              /\ sample' = [sample EXCEPT ![i] = live]
              /\ status' = [status EXCEPT ![i] = IF live = 0 THEN "diagnose" ELSE "write"]
              /\ UNCHANGED output
Line(n) == IF n = 0 THEN <<>> ELSE <<n,"LF">>
Send(i) == /\ status[i] = "write"
           /\ LET n == IF KeepSample THEN sample[i] ELSE live
                  first == Len(output[i])+1
              IN \/ /\ \E last \in first..2 :
                          /\ output' = [output EXCEPT ![i] = @ \o SubSeq(<<n,"LF">>,first,last)]
                          /\ status' = [status EXCEPT ![i] = IF last = 2 THEN "ok" ELSE "write"]
                 \/ /\ status' = [status EXCEPT ![i] = "diagnose"]
                    /\ UNCHANGED output
           /\ UNCHANGED sample
\* Both reporting the error and losing the diagnostic must terminate.
Error(i) == /\ ReturnError /\ status[i] = "diagnose"
            /\ \E result \in {"failed","lost"} : status' = [status EXCEPT ![i] = result]
            /\ UNCHANGED <<sample,output>>
Step(i) == /\ Observe(i) \/ Send(i) \/ Error(i)
           /\ UNCHANGED <<live,changed>>
Done(i) == status[i] \in {"ok","failed","lost"}
AllDone == \A i \in Callers : Done(i)
Next == Change \/ (\E i \in Callers : Step(i)) \/ (AllDone /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ (\A i \in Callers : WF_vars(Step(i)))
Preserved == \A i \in Callers :
    /\ output[i] = SubSeq(Line(sample[i]),1,Len(output[i]))
    /\ (status[i] = "ok" => sample[i] \in {1,2} /\ output[i] = Line(sample[i]))
    /\ (sample[i] = 0 => status[i] \in {"diagnose","failed","lost"} /\ output[i] = <<>>)
    /\ (status[i] \in {"failed","lost"} => Len(output[i]) < 2)
Progress == <>AllDone
==============================================================================
