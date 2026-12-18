-------------------------- MODULE FlushBatch ---------------------------
EXTENDS Naturals, Sequences, FiniteSets
\* Two operands. A peer can replace either name once. Capture is the
\* successful O_PATH lookup. Reopening through procfs retains its object.
CONSTANTS Pinned, ReleaseAll, FinishClosed
VARIABLES phase, next, path, capture, fds, attempted, errors, pipe, status
vars == <<phase,next,path,capture,fds,attempted,errors,pipe,status>>
Items == 1..2
Init == /\ phase = "pin" /\ next = 1 /\ path = <<1,2>>
        /\ capture = <<0,0>> /\ fds = <<0,0>> /\ attempted = <<0,0>>
        /\ errors = {} /\ pipe = "full" /\ status = "running"

Replace(i) == /\ path[i] = i
              /\ path' = [path EXCEPT ![i] = i+2]
              /\ UNCHANGED <<phase,next,capture,fds,attempted,errors,pipe,status>>

Pin == /\ phase = "pin"
       /\ capture' = [capture EXCEPT ![next] = path[next]]
       /\ phase' = "acquire"
       /\ UNCHANGED <<next,path,fds,attempted,errors,pipe,status>>

Acquire == /\ phase = "acquire"
           /\ phase' = IF next = 2 THEN "flush" ELSE "pin"
           /\ next' = IF next = 2 THEN 1 ELSE 2
           /\ UNCHANGED <<path,capture,attempted,pipe,status>>
           /\ \/ /\ fds' = [fds EXCEPT ![next] = IF Pinned THEN capture[next] ELSE path[next]]
                 /\ UNCHANGED errors
              \/ /\ errors' = errors \cup {next}
                 /\ UNCHANGED fds

Flush == /\ phase = "flush"
         /\ attempted' = [attempted EXCEPT ![next] = fds[next]]
         /\ fds' = IF ReleaseAll THEN [fds EXCEPT ![next] = 0] ELSE fds
         /\ errors' \in {errors, errors \cup {next}}
         /\ phase' = IF next = 2 THEN "report" ELSE "flush"
         /\ next' = IF next = 2 THEN 1 ELSE 2
         /\ UNCHANGED <<path,capture,pipe,status>>

Reader == /\ phase = "report" /\ errors # {} /\ pipe = "full"
          /\ pipe' \in {"closed","drained"}
          /\ UNCHANGED <<phase,next,path,capture,fds,attempted,errors,status>>

Report == /\ phase = "report"
          /\ (errors = {} \/ pipe = "drained" \/ (pipe = "closed" /\ FinishClosed))
          /\ status' = IF errors = {} THEN "ok" ELSE "failure"
          /\ phase' = "done"
          /\ UNCHANGED <<next,path,capture,fds,attempted,errors,pipe>>

Next == Pin \/ Acquire \/ Flush \/ Reader \/ Report \/ (\E i \in Items : Replace(i))
        \/ (phase = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Preserved == /\ \A i \in Items : attempted[i] \in {0,capture[i]}
             /\ (phase \in {"report","done"} =>
                 /\ fds = <<0,0>>
                 /\ \A i \in Items : attempted[i] # 0 \/ i \in errors)
             /\ (phase = "done" => (status = "ok") = (errors = {}))
Finished == <>(phase = "done")
========================================================================
