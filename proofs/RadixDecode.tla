------------------------- MODULE RadixDecode -------------------------
EXTENDS Naturals
CONSTANTS RejectHex, SkipNul, FlushPrefix, ReturnError
VARIABLES width, ignore, offset, consumed, used, firstBad, queued, sent, phase
vars == <<width,ignore,offset,consumed,used,firstBad,queued,sent,phase>>

\* A good group followed by another good group with one foreign byte
\* inserted before a digit. Either group may straddle any number of reads.
Bytes == IF width = 8 THEN 5 ELSE 4
Foreign == width + offset
Length == 2*width + 1
Partial == IF width = 8 THEN (offset*5) \div 8 ELSE 0
Expected == IF ignore THEN 2*Bytes ELSE Bytes + Partial
Init == /\ width \in {5,8} /\ ignore \in BOOLEAN /\ offset \in 0..(width-1)
        /\ consumed = 0 /\ used = 0 /\ firstBad = width
        /\ queued = 0 /\ sent = 0 /\ phase = "read"

\* Each read returns a nonempty chunk, EOF at the end, or a failure.
Read == /\ phase = "read" /\ UNCHANGED <<consumed,used,firstBad,queued,sent>>
        /\ phase' \in {IF consumed = Length THEN "ok" ELSE "scan", "fault"}

\* Each digit either ends this read or continues in the same buffer.
Scan == /\ phase = "scan" /\ consumed < Length
        /\ consumed' = consumed + 1 /\ UNCHANGED sent
        /\ LET foreign == consumed = Foreign
               skip == foreign /\ ignore /\ (width = 8 \/ SkipNul)
               invalid == foreign /\ ~skip /\ (width = 5 \/ RejectHex)
               full == ~skip /\ used + 1 = width
               stop == IF invalid THEN used ELSE firstBad
               reject == stop < width /\ (width = 5 \/ full)
               prefix == IF width = 8 THEN (5*stop) \div 8 ELSE 0
           IN /\ used' = IF skip THEN used ELSE IF full THEN 0 ELSE used + 1
              /\ firstBad' = stop
              /\ queued' = IF reject THEN (IF FlushPrefix THEN queued + prefix ELSE 0)
                           ELSE IF full THEN queued + Bytes ELSE queued
              /\ phase' \in IF reject THEN {"reject"}
                            ELSE IF consumed' = Length THEN {"write"}
                            ELSE {"scan","write"}

\* One sink accepts any nonempty prefix or fails before the next byte.
Publish == /\ phase \in {"write","reject"} /\ queued > 0
           /\ UNCHANGED <<consumed,used,firstBad>>
           /\ \/ /\ phase' = "fault" /\ UNCHANGED <<sent,queued>>
              \/ /\ UNCHANGED phase
                 /\ \E n \in 1..queued: sent' = sent+n /\ queued' = queued-n
Drain == /\ phase \in {"write","reject"} /\ queued = 0
         /\ phase' = IF phase = "reject" THEN "invalid" ELSE "read"
         /\ UNCHANGED <<consumed,used,firstBad,queued,sent>>
Fail == /\ phase = "fault" /\ ReturnError /\ phase' = "failed"
        /\ UNCHANGED <<consumed,used,firstBad,queued,sent>>
Done == phase \in {"ok","invalid","failed"}
Next == /\ UNCHANGED <<width,ignore,offset>>
        /\ (Read \/ Scan \/ Publish \/ Drain \/ Fail \/ (Done /\ UNCHANGED vars))
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

Produced == IF consumed < width THEN 0
            ELSE IF ignore THEN (IF consumed = Length THEN 2*Bytes ELSE Bytes)
            ELSE IF consumed >= 2*width THEN Bytes + Partial ELSE Bytes
Preserved == /\ used < width /\ sent + queued = Produced /\ sent <= Expected
             /\ (phase = "ok" => ignore /\ sent = Expected /\ used = 0)
             /\ (phase = "invalid" => ~ignore /\ sent = Expected)
             /\ (phase = "read" => queued = 0)
Terminates == <>Done
=======================================================================
