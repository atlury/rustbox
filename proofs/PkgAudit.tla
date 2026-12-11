----------------------------- MODULE PkgAudit -----------------------------
EXTENDS Sequences, FiniteSets
Writers == {1,2}
Files == {"a","b"}
VARIABLES entry, phase, pin, owner, data
vars == <<entry, phase, pin, owner, data>>
Init == /\ entry \in Files
        /\ phase = [w \in Writers |-> "pin"]
        /\ pin = [w \in Writers |-> "none"]
        /\ owner = [f \in Files |-> 0]
        /\ data = [f \in Files |-> <<>>]
Swap == /\ entry' \in Files
        /\ UNCHANGED <<phase,pin,owner,data>>
Pin(w) == /\ phase[w] = "pin"
          /\ pin' = [pin EXCEPT ![w] = entry]
          /\ phase' = [phase EXCEPT ![w] = "lock"]
          /\ UNCHANGED <<entry,owner,data>>
Lock(w) == /\ phase[w] = "lock"
           /\ IF owner[pin[w]] = 0
              THEN /\ owner' = [owner EXCEPT ![pin[w]] = w]
                   /\ phase' = [phase EXCEPT ![w] = "truncate"]
              ELSE /\ phase' = [phase EXCEPT ![w] = "done"]
                   /\ UNCHANGED owner
           /\ UNCHANGED <<entry,pin,data>>
Reset(w) == /\ phase[w] = "truncate"
            /\ data' = [data EXCEPT ![pin[w]] = <<>>]
            /\ phase' = [phase EXCEPT ![w] = "write1"]
            /\ UNCHANGED <<entry,pin,owner>>
Write(w) == /\ phase[w] \in {"write1","write2"}
            /\ data' = [data EXCEPT ![pin[w]] = Append(@,w)]
            /\ phase' = [phase EXCEPT ![w] = IF @ = "write1" THEN "write2" ELSE "close"]
            /\ UNCHANGED <<entry,pin,owner>>
Close(w) == /\ phase[w] = "close"
            /\ owner' = [owner EXCEPT ![pin[w]] = 0]
            /\ phase' = [phase EXCEPT ![w] = "done"]
            /\ UNCHANGED <<entry,pin,data>>
Step(w) == Pin(w) \/ Lock(w) \/ Reset(w) \/ Write(w) \/ Close(w)
Next == Swap \/ (\E w \in Writers : Step(w))
Spec == Init /\ [][Next]_vars /\ (\A w \in Writers : WF_vars(Step(w)))
Exclusive == \A w \in Writers : phase[w] \in {"truncate","write1","write2","close"} => owner[pin[w]] = w
Unmixed == \A f \in Files : \A i,j \in DOMAIN data[f] : data[f][i] = data[f][j]
Stops == <>(\A w \in Writers : phase[w] = "done")
=============================================================================
