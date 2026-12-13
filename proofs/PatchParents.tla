-------------------------- MODULE PatchParents --------------------------
EXTENDS Naturals
(*
A batch creates a parent, its child and two files. Another cooperating
writer can claim the parent between mkdir and the nonblocking lock.
Failure before publication rolls back empty new directories only.
*)
VARIABLES phase, parent, child, locked, files, valid, dry
vars == <<phase,parent,child,locked,files,valid,dry>>
Init == /\ phase = "plan" /\ parent = "absent" /\ child = FALSE
        /\ locked = FALSE /\ files = 0 /\ valid \in BOOLEAN /\ dry \in BOOLEAN
Plan == /\ phase = "plan"
        /\ phase' = IF dry THEN "done" ELSE "acquire"
        /\ parent' = IF dry THEN parent ELSE "ours"
        /\ UNCHANGED <<child,locked,files,valid,dry>>
Acquire == /\ phase = "acquire"
           /\ phase' = "create" /\ locked' = TRUE
           /\ UNCHANGED <<parent,child,files,valid,dry>>
Compete == /\ phase = "acquire" /\ phase' = "cleanup"
           /\ parent' = "occupied"
           /\ UNCHANGED <<child,locked,files,valid,dry>>
Create == /\ phase = "create" /\ child' = TRUE /\ phase' = "publish"
          /\ UNCHANGED <<parent,locked,files,valid,dry>>
Publish == /\ phase = "publish" /\ valid /\ files' = files + 1
           /\ phase' = IF files = 1 THEN "done" ELSE "publish"
           /\ UNCHANGED <<parent,child,locked,valid,dry>>
Fail == /\ phase \in {"acquire", "create", "publish"} /\ phase' = "cleanup"
        /\ UNCHANGED <<parent,child,locked,files,valid,dry>>
Clean == /\ phase = "cleanup"
         /\ IF child /\ files = 0 THEN /\ child' = FALSE /\ UNCHANGED <<parent,phase>>
            ELSE /\ phase' = "done" /\ child' = child
                 /\ parent' = IF parent = "ours" /\ ~child THEN "absent" ELSE parent
         /\ UNCHANGED <<locked,files,valid,dry>>
Next == Plan \/ Acquire \/ Compete \/ Create \/ Publish \/ Fail \/ Clean
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Safe == /\ (files > 0 => valid /\ ~dry /\ locked /\ child)
        /\ (child => parent = "ours")
        /\ (dry => parent = "absent")
        /\ (phase = "done" /\ files = 0 => ~child /\ parent # "ours")
PreserveOther == [](parent = "occupied" => [] (parent = "occupied"))
Terminates == <> (phase = "done")
=========================================================================
