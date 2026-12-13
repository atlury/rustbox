------------------------------ MODULE AwkOutputs ------------------------------
EXTENDS Naturals
(*
  Two changed slots. Each action that replaces a file holds the directory
  lock. A cooperating writer can intervene before or between such actions.
  "old" denotes the exact initial stamp, including absence. A crash can
  leave a prefix of published outputs. No group rollback is assumed.
*)
Slots == 1..2
VARIABLES files, phase, next, approved, valid, published, clobber
vars == <<files, phase, next, approved, valid, published, clobber>>
Init == /\ files = [i \in Slots |-> "old"]
        /\ phase = "run" /\ next = 1 /\ published = {}
        /\ approved = FALSE /\ valid = FALSE /\ clobber = FALSE
Worker == /\ phase = "run" /\ approved' \in BOOLEAN
          /\ phase' = IF approved' THEN "inspect" ELSE "done"
          /\ UNCHANGED <<files, next, valid, published, clobber>>
Inspect == /\ phase = "inspect"
           /\ valid' = ((valid \/ next = 1) /\ files[next] = "old")
           /\ phase' = IF ~valid' THEN "done" ELSE IF next = 2 THEN "save" ELSE "inspect"
           /\ next' = IF next = 2 THEN 1 ELSE 2
           /\ UNCHANGED <<files, approved, published, clobber>>
Save == /\ phase = "save"
        /\ IF files[next] = "old"
           THEN /\ files' = [files EXCEPT ![next] = "new"]
                /\ published' = published \cup {next}
                /\ clobber' = (clobber \/ files[next] = "other")
                /\ phase' = IF next = 2 THEN "done" ELSE "save"
           ELSE /\ phase' = "done" /\ UNCHANGED <<files, published, clobber>>
        /\ next' = 2 /\ UNCHANGED <<approved, valid>>
Other == /\ phase # "done"
         /\ \E i \in Slots: files' = [files EXCEPT ![i] = "other"]
         /\ UNCHANGED <<phase, next, approved, valid, published, clobber>>
Stop == /\ phase' = "done"
        /\ UNCHANGED <<files, next, approved, valid, published, clobber>>
Spec == Init /\ [][Worker \/ Inspect \/ Save \/ Other \/ Stop]_vars
Preserved == /\ ~clobber
             /\ (published # {} => approved /\ valid)
             /\ (2 \in published => 1 \in published)
             /\ \A i \in Slots: files[i] = "new" => i \in published
===============================================================================
