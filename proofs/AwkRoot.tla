------------------------------ MODULE AwkRoot ------------------------------
EXTENDS Naturals
(*
  The resolver supplies the object's location at pin time. A rename can change
  the pathname at any step. fstat and the procfd reopen use the live pin.
*)
Objects == {"first", "second", "device", "outside"}
Inside == {"first", "second", "device"}
Regular == {"first", "second", "outside"}
VARIABLES name, phase, pin, reader, observed
vars == <<name, phase, pin, reader, observed>>
Init == /\ name \in Objects /\ phase = "lookup"
        /\ pin = "none" /\ reader = "none" /\ observed = "none"
Rename == /\ name' \in Objects /\ UNCHANGED <<phase,pin,reader,observed>>
Lookup == /\ phase = "lookup"
          /\ IF name \in Inside THEN /\ phase' = "inspect" /\ pin' = name
                                ELSE /\ phase' = "done" /\ pin' = "none"
          /\ observed' = name /\ UNCHANGED <<name,reader>>
Inspect == /\ phase = "inspect"
           /\ phase' = IF pin \in Regular THEN "reopen" ELSE "done"
           /\ UNCHANGED <<name,pin,reader,observed>>
Reopen == /\ phase = "reopen" /\ reader' = pin /\ pin' = "none"
          /\ phase' = "done" /\ UNCHANGED <<name,observed>>
Next == Rename \/ Lookup \/ Inspect \/ Reopen
Spec == Init /\ [][Next]_vars
SameRegularInput == reader # "none" =>
                    reader = observed /\ reader \in Inside \cap Regular
============================================================================
