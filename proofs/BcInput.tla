------------------------------ MODULE BcInput ------------------------------
EXTENDS Naturals, Sequences
(* A producer supplies input across arbitrary read boundaries. The parser
   and read() consume the same buffered stdin. Each item stands for one line. *)
Input == <<"read", "17", "read", "23", "halt", "unused">>
VARIABLES sent, buf, used, mode, values
vars == <<sent,buf,used,mode,values>>
Init == /\ sent = 0 /\ buf = <<>> /\ used = 0 /\ mode = "program" /\ values = <<>>
Fill == /\ sent < Len(Input)
        /\ \E n \in 1..(Len(Input)-sent):
              /\ sent' = sent+n /\ buf' = buf \o SubSeq(Input,sent+1,sent+n)
        /\ UNCHANGED <<used,mode,values>>
Consume == /\ mode # "halt" /\ Len(buf)>0
           /\ used'=used+1 /\ buf'=Tail(buf) /\ UNCHANGED sent
           /\ IF mode="data" THEN /\ mode'="program" /\ values'=Append(values,Head(buf))
              ELSE /\ mode'=IF Head(buf)="read" THEN "data" ELSE "halt"
                   /\ UNCHANGED values
Next == Fill \/ Consume \/ (mode="halt" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Fill) /\ WF_vars(Consume)
Conserved == used <= sent /\ buf = SubSeq(Input,used+1,sent)
Result == mode="halt" => used=5 /\ values = <<"17","23">>
Finishes == <>(mode="halt")
============================================================================
