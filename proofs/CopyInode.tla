------------------------------ MODULE CopyInode ------------------------------
CONSTANT Inodes
VARIABLES src, dst, input, output, phase, modified
vars == <<src,dst,input,output,phase,modified>>
Init == /\ src \in Inodes /\ dst \in Inodes
        /\ input = "none" /\ output = "none" /\ modified = {} /\ phase = "source"
Rebind == /\ src' \in Inodes /\ dst' \in Inodes
          /\ UNCHANGED <<input,output,phase,modified>>
OpenSource == /\ phase = "source" /\ input' = src /\ phase' = "destination"
              /\ UNCHANGED <<src,dst,output,modified>>
OpenDest == /\ phase = "destination" /\ output' = dst /\ phase' = "compare"
            /\ UNCHANGED <<src,dst,input,modified>>
Compare == /\ phase = "compare" /\ phase' = IF input = output THEN "reject" ELSE "write"
           /\ UNCHANGED <<src,dst,input,output,modified>>
Write == /\ phase = "write" /\ modified' = {output} /\ phase' = "done"
         /\ UNCHANGED <<src,dst,input,output>>
Next == Rebind \/ OpenSource \/ OpenDest \/ Compare \/ Write
Spec == Init /\ [][Next]_vars
InputPreserved == input \notin modified
==============================================================================
