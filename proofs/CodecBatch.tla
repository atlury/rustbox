--------------------------- MODULE CodecBatch ---------------------------
EXTENDS Naturals, Sequences

\* The first two inputs are offered to pthread_create in order. The
\* caller encodes the third only if both creates succeeded. Each started
\* task eventually produces one reply. Joins return in handle order.
CONSTANTS JoinAll, ReturnError, InOrder
VARIABLES phase, made, replies, joined, failed, stage, output
vars == <<phase,made,replies,joined,failed,stage,output>>

Init == /\ phase = "start" /\ made = 0 /\ joined = 0 /\ failed = FALSE
        /\ replies = <<"idle","idle","idle">> /\ stage = <<>> /\ output = <<0>>

Start == /\ phase = "start"
         /\ made' = made + 1
         /\ replies' = [replies EXCEPT ![made+1] = "running"]
         /\ phase' = IF made' = 2 THEN "local" ELSE "start"
         /\ UNCHANGED <<joined,failed,stage,output>>

Denied == /\ phase = "start"
          /\ phase' = IF JoinAll THEN "collect" ELSE "abort"
          /\ failed' = TRUE
          /\ UNCHANGED <<made,replies,joined,stage,output>>

Reply(i) == /\ IF i = 3 THEN phase = "local" ELSE replies[i] = "running"
            /\ \E r \in {"ok","error"} : replies' = [replies EXCEPT ![i] = r]
            /\ phase' = IF i = 3 THEN "collect" ELSE phase
            /\ UNCHANGED <<made,joined,failed,stage,output>>

Join == /\ phase = "collect" /\ joined < made
        /\ replies[joined+1] \in {"ok","error"}
        /\ joined' = joined + 1
        /\ failed' \in {failed,TRUE}
        /\ UNCHANGED <<phase,made,replies,stage,output>>

Finish == /\ phase = "collect" /\ joined = made
          /\ (~failed \/ ReturnError)
          /\ phase' = IF failed THEN "abort" ELSE "emit"
          /\ UNCHANGED <<made,replies,joined,failed,stage,output>>

Emit == /\ phase = "emit"
        /\ LET i == IF InOrder THEN Len(stage)+1 ELSE 3-Len(stage) IN
           \/ /\ replies[i] = "ok" /\ stage' = Append(stage,i)
              /\ phase' = IF Len(stage') = 3 THEN "commit" ELSE "emit"
              /\ failed' = FALSE
           \/ /\ phase' = "abort" /\ failed' = TRUE /\ UNCHANGED stage
        /\ UNCHANGED <<made,replies,joined,output>>

Commit == /\ phase = "commit" /\ phase' = "done" /\ output' = stage
          /\ UNCHANGED <<made,replies,joined,failed,stage>>

Terminal == phase \in {"abort","done"}
Next == Start \/ Denied \/ (\E i \in 1..3 : Reply(i)) \/ Join \/ Finish
        \/ Emit \/ Commit \/ (Terminal /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

Preserved == /\ (Terminal => joined = made)
             /\ stage = [i \in 1..Len(stage) |-> i]
             /\ (phase = "abort" => failed)
             /\ IF phase = "done" THEN
                  /\ ~failed /\ made = 2 /\ replies = <<"ok","ok","ok">>
                  /\ output = <<1,2,3>>
                ELSE output = <<0>>
Finished == <>Terminal
=========================================================================
