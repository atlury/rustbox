--------------------------- MODULE ContextRead ---------------------------
EXTENDS Naturals, Sequences
CONSTANTS KeepSample, ReturnError
VARIABLES generation, sampled, written, failed, done, interrupts
vars == <<generation,sampled,written,failed,done,interrupts>>
Callers == {1,2}
\* A directory rename or a different caller's terminal can change the
\* next observation. A sampled name need not remain a current path.
Value(i,g) == 2*i + g
Init == /\ generation = 0 /\ sampled = [i \in Callers |-> 0]
        /\ written = [i \in Callers |-> <<>>]
        /\ failed = {} /\ done = {} /\ interrupts = Callers
Rename == /\ generation = 0 /\ generation' = 1
          /\ UNCHANGED <<sampled,written,failed,done,interrupts>>
Sample(i) == /\ sampled[i] = 0
             /\ sampled' = [sampled EXCEPT ![i] = Value(i,generation)]
             /\ UNCHANGED <<generation,written,failed,done,interrupts>>
Ready(i) == sampled[i] # 0 /\ i \notin failed /\ Len(written[i]) < 2
Interrupt(i) == /\ Ready(i) /\ i \in interrupts
                /\ interrupts' = interrupts \ {i}
                /\ UNCHANGED <<generation,sampled,written,failed,done>>
\* Two fragments represent a possible short write. The receiver either
\* accepts the next fragment or reports an error, with finite interruptions.
Service(i) == /\ Ready(i)
              /\ \/ /\ written' = [written EXCEPT ![i] =
                       Append(@, IF KeepSample THEN sampled[i] ELSE Value(i,generation))]
                    /\ UNCHANGED failed
                 \/ /\ failed' = failed \cup {i} /\ UNCHANGED written
              /\ UNCHANGED <<generation,sampled,done,interrupts>>
Finish(i) == /\ i \notin done
             /\ (Len(written[i]) = 2 \/ (i \in failed /\ ReturnError))
             /\ done' = done \cup {i}
             /\ UNCHANGED <<generation,sampled,written,failed,interrupts>>
Next == Rename \/ (\E i \in Callers : Sample(i) \/ Interrupt(i) \/ Service(i) \/ Finish(i))
        \/ (done = Callers /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Preserved == \A i \in Callers :
    /\ (\A j \in DOMAIN written[i] : written[i][j] = sampled[i])
    /\ (i \in done => (i \in failed) = (Len(written[i]) < 2))
Progress == <>(done = Callers)
==========================================================================
