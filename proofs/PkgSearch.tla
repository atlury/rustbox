----------------------------- MODULE PkgSearch -----------------------------
EXTENDS Naturals, Sequences
(* Two pinned roots, each with an uninstalled and an installed filename in that
   order. A replacement can change any filename between probes or after pinning. *)
Slots == 1..4
Values == {"missing", "denied", "first", "second"}
VARIABLES entries, uninstalled, phase, index, tried, pin, result
vars == <<entries, uninstalled, phase, index, tried, pin, result>>
Init == /\ entries \in [Slots -> Values] /\ uninstalled \in BOOLEAN
        /\ phase = "lookup" /\ index = IF uninstalled THEN 1 ELSE 2
        /\ tried = <<>> /\ pin = "none" /\ result = "none"
Replace == /\ \E i \in Slots, v \in Values : entries' = [entries EXCEPT ![i] = v]
           /\ UNCHANGED <<uninstalled,phase,index,tried,pin,result>>
Lookup == /\ phase = "lookup"
          /\ LET entry == entries[index] IN
             /\ tried' = Append(tried, [slot |-> index, value |-> entry])
             /\ IF entry = "missing" /\ index < 4
                THEN /\ index' = index + (IF uninstalled THEN 1 ELSE 2) /\ UNCHANGED <<pin,phase>>
                ELSE /\ index' = index
                     /\ phase' = IF entry \in {"first","second"} THEN "reopen" ELSE "done"
                     /\ pin' = entry
          /\ UNCHANGED <<entries,uninstalled,result>>
Reopen == /\ phase = "reopen" /\ result' = pin /\ phase' = "done"
          /\ UNCHANGED <<entries,uninstalled,index,tried,pin>>
Next == Lookup \/ Reopen \/ Replace
Spec == Init /\ [][Next]_vars /\ WF_vars(Lookup) /\ WF_vars(Reopen)
Order == \A j \in 1..Len(tried) : tried[j].slot = IF uninstalled THEN j ELSE 2*j
PriorMiss == \A j \in 1..(Len(tried)-1) : tried[j].value = "missing"
SameFile == result # "none" => result \in {"first","second"} /\ result = tried[Len(tried)].value
Stops == <>(phase = "done")
============================================================================
