------------------------------ MODULE EntryRace -------------------------------
EXTENDS Naturals, FiniteSets
CONSTANT Atomic
VARIABLES remove, faults, slot, pending, ready, success
vars == <<remove, faults, slot, pending, ready, success>>
Clients == {1,2}
Initial == IF remove THEN 3 ELSE 0
Init == /\ remove \in BOOLEAN /\ faults \in SUBSET Clients
        /\ slot = Initial /\ pending = Clients /\ ready = {} /\ success = {}

\* Two callers start with either an empty link destination or one removable entry.
Prepare(i) == /\ i \notin ready /\ ready' = ready \cup {i}
              /\ UNCHANGED <<slot, pending, success>>
Apply(i) ==
    /\ i \in ready /\ pending' = pending \ {i} /\ UNCHANGED ready
    /\ IF i \notin faults /\ (~Atomic \/ slot = Initial)
          THEN /\ slot' = IF remove THEN 0 ELSE i
               /\ success' = success \cup {i}
          ELSE UNCHANGED <<slot, success>>
Next == /\ UNCHANGED <<remove, faults>>
        /\ ((\E i \in pending : Prepare(i) \/ Apply(i)) \/ (pending = {} /\ UNCHANGED vars))
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Preserved == /\ Cardinality(success) <= 1 /\ success \cap faults = {}
             /\ (success = {} => slot = Initial)
             /\ (success # {} => IF remove THEN slot = 0 ELSE success = {slot})
             /\ (pending = {} /\ faults # Clients => success # {})
Finished == <>(pending = {})
===============================================================================
