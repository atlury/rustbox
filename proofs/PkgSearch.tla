----------------------------- MODULE PkgSearch -----------------------------
EXTENDS Naturals, Sequences
(* The two directory descriptors are already pinned. Within each directory,
   another process can replace the name at any time. Search advances only
   after ENOENT. An escape or nonregular inode terminates the query. *)
Values == {"missing", "denied", "first", "second"}
VARIABLES entries, phase, index, tried, pin, result
vars == <<entries, phase, index, tried, pin, result>>
Init == /\ entries \in [1..2 -> Values] /\ phase = "lookup" /\ index = 1
        /\ tried = <<>> /\ pin = "none" /\ result = "none"
Replace == /\ entries' \in [1..2 -> Values] /\ UNCHANGED <<phase,index,tried,pin,result>>
Lookup == /\ phase = "lookup"
          /\ LET entry == entries[index] IN
             /\ tried' = Append(tried,entry)
             /\ IF entry = "missing" /\ index < 2
                THEN /\ index' = index + 1 /\ UNCHANGED <<pin,phase>>
                ELSE /\ index' = index
                     /\ phase' = IF entry \in {"first","second"} THEN "reopen" ELSE "done"
                     /\ pin' = entry
          /\ UNCHANGED <<entries,result>>
Reopen == /\ phase = "reopen" /\ result' = pin /\ phase' = "done"
          /\ UNCHANGED <<entries,index,tried,pin>>
Next == Lookup \/ Reopen \/ Replace
Spec == Init /\ [][Next]_vars /\ WF_vars(Lookup) /\ WF_vars(Reopen)
PriorMiss == \A j \in 1..(Len(tried)-1) : tried[j] = "missing"
SameFile == result # "none" => result \in {"first","second"} /\ result = tried[index]
Stops == <>(phase = "done")
============================================================================
