----------------------------- MODULE PkgCache -----------------------------
EXTENDS Naturals, Sequences
(* Two probes of the same leaf. A rename may race either lookup or the read
   through the pinned descriptor. A missing leaf is not cached. *)
Values == {"absent", "original", "replacement"}
VARIABLES reuse, name, saved, phase, pin, trace
vars == <<reuse,name,saved,phase,pin,trace>>
Init == /\ reuse \in BOOLEAN /\ name \in Values /\ saved = "absent"
        /\ phase = "lookup" /\ pin = "absent" /\ trace = <<>>
Rename == /\ name' \in Values /\ UNCHANGED <<reuse,saved,phase,pin,trace>>
Hit == /\ phase = "lookup" /\ reuse /\ saved # "absent" /\ phase' = "next"
       /\ trace' = Append(trace,[cold |-> FALSE, opened |-> "absent", result |-> saved])
       /\ UNCHANGED <<reuse,name,saved,pin>>
Open == /\ phase = "lookup" /\ ~(reuse /\ saved # "absent")
        /\ pin' = name /\ phase' = "read" /\ UNCHANGED <<reuse,name,saved,trace>>
Read == /\ phase = "read" /\ phase' = "next"
        /\ trace' = Append(trace,[cold |-> TRUE, opened |-> pin, result |-> pin])
        /\ saved' = (IF reuse THEN pin ELSE saved) /\ UNCHANGED <<reuse,name,pin>>
Advance == /\ phase = "next" /\ phase' = IF Len(trace) = 2 THEN "done" ELSE "lookup"
           /\ UNCHANGED <<reuse,name,saved,pin,trace>>
Probe == Hit \/ Open \/ Read \/ Advance
Spec == Init /\ [][Rename \/ Probe]_vars /\ WF_vars(Probe)
Reads == \A i \in 1..Len(trace) :
           /\ trace[i].cold = (i = 1 \/ ~reuse \/ trace[1].result = "absent")
           /\ trace[i].result = IF trace[i].cold THEN trace[i].opened ELSE trace[1].result
Stops == <>(phase = "done")
=============================================================================
