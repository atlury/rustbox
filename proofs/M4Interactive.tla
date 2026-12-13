-------------------------- MODULE M4Interactive --------------------------
EXTENDS Naturals, Sequences
(* A pipe writer sends one line, waits for its response, sends a line
   with a two-byte quoted literal, then waits again before closing.
   0 is newline, 33 and 55 stand for the opening and closing delimiters. *)
Input == <<1,0,3,3,4,5,5,0>>
Expected == <<1,0,4,0>>
VARIABLES sent, closed, pipe, buf, parsed, quoted, pending, visible, done, failed
v == <<sent,closed,pipe,buf,parsed,quoted,pending,visible,done,failed>>
Init == /\ sent = 0 /\ closed = FALSE
        /\ pipe = <<>> /\ buf = <<>> /\ parsed = <<>> /\ quoted = FALSE
        /\ pending = <<>> /\ visible = <<>> /\ done = FALSE /\ failed = FALSE
Write == /\ sent < Len(Input) /\ Len(pipe) < 2
         /\ (sent = 2 => Len(visible) = 2)
         /\ pipe' = Append(pipe, Input[sent+1]) /\ sent' = sent + 1
         /\ UNCHANGED <<closed,buf,parsed,quoted,pending,visible,done,failed>>
Close == /\ ~closed /\ sent = Len(Input) /\ Len(visible) = Len(Expected)
         /\ closed' = TRUE
         /\ UNCHANGED <<sent,pipe,buf,parsed,quoted,pending,visible,done,failed>>
Wanted == IF buf = <<>> THEN 1 ELSE IF Head(buf) = (IF quoted THEN 5 ELSE 3) THEN 2 ELSE 1
Read == /\ pending = <<>> /\ Len(buf) < Wanted
        /\ \E n \in 1..Len(pipe) :
            /\ buf' = buf \o SubSeq(pipe,1,n) /\ pipe' = SubSeq(pipe,n+1,Len(pipe))
        /\ UNCHANGED <<sent,closed,parsed,quoted,pending,visible,done,failed>>
Fail == /\ pending = <<>> /\ Len(buf) < Wanted /\ failed' = TRUE /\ done' = TRUE
        /\ UNCHANGED <<sent,closed,pipe,buf,parsed,quoted,pending,visible>>
Parse == /\ pending = <<>> /\ Len(buf) >= Wanted
         /\ LET delim == Wanted = 2 /\ buf[1] = buf[2]
                n == IF delim THEN 2 ELSE 1
            IN /\ quoted' = IF delim THEN ~quoted ELSE quoted
               /\ parsed' = parsed \o SubSeq(buf,1,n)
               /\ buf' = SubSeq(buf,n+1,Len(buf))
               /\ pending' = IF delim THEN <<>> ELSE <<Head(buf)>>
         /\ UNCHANGED <<sent,closed,pipe,visible,done,failed>>
Flush == /\ pending # <<>> /\ visible' = visible \o pending /\ pending' = <<>>
         /\ UNCHANGED <<sent,closed,pipe,buf,parsed,quoted,done,failed>>
Eof == /\ closed /\ pipe = <<>> /\ buf = <<>> /\ pending = <<>> /\ done' = TRUE
       /\ UNCHANGED <<sent,closed,pipe,buf,parsed,quoted,pending,visible,failed>>
Normal == Write \/ Close \/ Read \/ Parse \/ Flush \/ Eof
Next == IF done THEN UNCHANGED v ELSE Normal \/ Fail
Spec == Init /\ [][Next]_v /\ WF_v(Next)
Conserved == parsed \o buf \o pipe = SubSeq(Input,1,sent)
Prefix == visible = SubSeq(Expected,1,Len(visible)) /\ Len(visible) <= Len(Expected)
Complete == (done /\ ~failed) => (closed /\ visible = Expected /\ ~quoted /\ parsed = Input)
(* An available error branch must not hide a deadlock on a healthy pipe. *)
CanContinue == ~done => ENABLED Normal
Progress == <>done
=========================================================================
