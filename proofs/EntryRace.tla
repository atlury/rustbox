------------------------------ MODULE EntryRace -------------------------------
EXTENDS Naturals
CONSTANT Atomic
VARIABLES initial, remove, faults, slot, pending, ready, success
vars == <<initial, remove, faults, slot, pending, ready, success>>
Clients == {1,2}
\* 0 is absent, 3 is the original inode. Each link caller has its own inode.
Init == /\ initial \in {0,3} /\ remove \in SUBSET Clients /\ faults \in SUBSET Clients
        /\ slot = initial /\ pending = Clients /\ ready = {} /\ success = {}

Prepare(i) == /\ i \notin ready /\ ready' = ready \cup {i}
              /\ UNCHANGED <<slot, pending, success>>
Apply(i) ==
    LET seen == IF Atomic THEN slot ELSE initial IN
    /\ i \in ready /\ pending' = pending \ {i} /\ UNCHANGED ready
    /\ IF i \notin faults /\ ((seen # 0) = (i \in remove))
          THEN /\ slot' = IF i \in remove THEN 0 ELSE i
               /\ success' = success \cup {i}
          ELSE UNCHANGED <<slot, success>>
Next == /\ UNCHANGED <<initial, remove, faults>>
        /\ ((\E i \in pending : Prepare(i) \/ Apply(i)) \/ (pending = {} /\ UNCHANGED vars))
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* Independent sequential contract. Check both orders and every completed prefix.
Step(i, state) ==
    LET name == state[1] IN
    IF i \in faults THEN state
    ELSE IF i \in remove THEN
        IF name = 0 THEN state ELSE <<0, state[2] \cup {i}>>
    ELSE IF name # 0 THEN state ELSE <<i, state[2] \cup {i}>>
Start == <<initial, {}>>
Preserved == LET result == <<slot, success>> IN
             CASE pending = Clients -> result = Start
               [] pending = {} -> result \in {Step(1,Step(2,Start)),Step(2,Step(1,Start))}
               [] OTHER -> \E i \in Clients \ pending : result = Step(i,Start)
Finished == <>(pending = {})
===============================================================================
