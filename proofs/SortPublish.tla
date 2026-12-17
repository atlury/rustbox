---------------------------- MODULE SortPublish ----------------------------
EXTENDS Naturals, Sequences
\* Two writers, distinct private files, one target. A failed cleanup can
\* leave a private file. Rename and return are deliberately separate steps.
W == {1,2}
VARIABLES pc, temp, target, result, commits
vars == <<pc,temp,target,result,commits>>
Init == /\ pc = [w \in W |-> "prepare"] /\ temp = {}
        /\ target = 0 /\ result = [w \in W |-> "pending"] /\ commits = <<>>
Move(w,next) == pc' = [pc EXCEPT ![w] = next]
Advance(w,next) == Move(w,next) /\ UNCHANGED <<target,result,commits>>
Write(w) ==
    \/ /\ pc[w] = "prepare"
       /\ \/ /\ Advance(w,"write") /\ temp' = temp \cup {w}
          \/ /\ Advance(w,"failed") /\ UNCHANGED temp
    \/ /\ pc[w] \in {"write","mode","close"}
       /\ Advance(w, CASE pc[w] = "write" -> "mode" [] pc[w] = "mode" -> "close"
                          [] OTHER -> "rename")
       /\ UNCHANGED temp
    \/ /\ pc[w] \in {"write","mode","close","rename"}
       /\ Advance(w,"cleanup") /\ UNCHANGED temp
    \/ /\ pc[w] = "cleanup" /\ Advance(w,"failed") /\ temp' \in {temp,temp \ {w}}
    \/ /\ pc[w] = "rename" /\ Move(w,"published") /\ target' = w
       /\ temp' = temp \ {w} /\ commits' = Append(commits,w) /\ UNCHANGED result
    \/ /\ pc[w] \in {"failed","published"} /\ Move(w,"done")
       /\ result' = [result EXCEPT ![w] = IF pc[w] = "published" THEN "ok" ELSE "error"]
       /\ UNCHANGED <<target,temp,commits>>
Done == \A w \in W : pc[w] = "done"
Next == (\E w \in W : Write(w)) \/ (Done /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
LastWriter == target = IF commits = <<>> THEN 0 ELSE commits[Len(commits)]
Consistent == \A w \in W :
    LET won == \E i \in DOMAIN commits : commits[i] = w IN
        /\ (won <=> (pc[w] = "published" \/ result[w] = "ok"))
        /\ (won => w \notin temp)
        /\ (pc[w] \in {"write","mode","close","rename","cleanup"} => w \in temp)
Terminates == <>Done
=============================================================================
