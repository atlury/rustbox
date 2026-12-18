------------------------------ MODULE Printenv ------------------------------
EXTENDS Naturals, Sequences
CONSTANTS FlushEach, ReturnError
VARIABLES widths, next, pending, accepted, missing, failed, status
vars == <<widths,next,pending,accepted,missing,failed,status>>
\* Zero denotes an absent name. Each positive length includes the terminator.
Indexes == 1..3
Init == /\ widths \in [Indexes -> 0..3]
        /\ next = 1 /\ pending = 0 /\ accepted = 0 /\ status = 3
        /\ missing = FALSE /\ failed = FALSE
Load == /\ ~failed /\ next \in Indexes /\ (pending = 0 \/ ~FlushEach)
        /\ pending' = pending + widths[next]
        /\ missing' = (missing \/ widths[next] = 0)
        /\ next' = next + 1
        /\ UNCHANGED <<accepted,failed,status>>
Serve == /\ ~failed /\ pending > 0 /\ (FlushEach \/ next = 4)
         /\ \/ /\ \E k \in 1..pending :
                       /\ accepted' = accepted+k /\ pending' = pending-k
               /\ UNCHANGED failed
            \/ /\ failed' = TRUE /\ UNCHANGED <<accepted,pending>>
         /\ UNCHANGED <<next,missing,status>>
Finish == /\ (IF failed THEN ReturnError ELSE next = 4 /\ pending = 0)
          /\ status' = IF failed THEN 2 ELSE IF missing THEN 1 ELSE 0
          /\ UNCHANGED <<next,pending,accepted,missing,failed>>
Next == /\ UNCHANGED widths
        /\ (IF status = 3 THEN Load \/ Serve \/ Finish ELSE UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Read(i) == IF next > i THEN widths[i] ELSE 0
Preserved == /\ pending <= 3
             /\ accepted + pending = Read(1)+Read(2)+Read(3)
             /\ missing = (\E i \in Indexes : i < next /\ widths[i] = 0)
             /\ (status # 3 => (status = 2) = failed)
             /\ (status < 2 => next = 4 /\ pending = 0 /\ (status = 1) = missing)
Progress == <>(status # 3)
==============================================================================
