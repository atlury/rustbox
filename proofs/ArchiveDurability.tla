----------------------- MODULE ArchiveDurability -----------------------
EXTENDS Naturals
CONSTANTS SyncFile, SyncDir
\* One complete named result, private staging, initially durable input.
\* File data and the destination directory can reach disk independently.
\* A successful sync guarantees the corresponding fact. Failure makes
\* no such promise. The two directories may be on separate filesystems.
VARIABLES pc, data, name, source
vars == <<pc,data,name,source>>
copies == <<data,name,source>>
Init == pc = "write" /\ data = FALSE /\ name = FALSE /\ source = TRUE

\* A crash may lose any writes that have not reached disk. Taking the
\* lower bound on recovery suffices to check that one full copy survives.
Terminal == pc \in {"failed","done","crash"}
Advance ==
    \/ /\ pc = "write" /\ pc' = "file" /\ UNCHANGED copies
    \/ /\ pc = "file" /\ pc' = "close" /\ data' = (SyncFile \/ data)
       /\ UNCHANGED <<name,source>>
    \/ /\ pc = "close" /\ pc' = "rename" /\ UNCHANGED copies
    \/ /\ pc = "rename" /\ pc' = "dir" /\ UNCHANGED copies
    \/ /\ pc = "dir" /\ pc' = "claim" /\ name' = (SyncDir \/ name)
       /\ UNCHANGED <<data,source>>
    \* Stop relying on the input as soon as the original name moves.
    \/ /\ pc = "claim" /\ pc' = "held" /\ source' = FALSE /\ UNCHANGED <<data,name>>
    \/ /\ pc = "held" /\ pc' = "done" /\ UNCHANGED copies
    \/ /\ ~Terminal /\ pc' \in {"crash","failed"} /\ UNCHANGED copies
Flush ==
    \/ /\ pc \in {"file","close","rename","dir","claim","held"} /\ ~data
       /\ data' = TRUE /\ UNCHANGED <<pc,name,source>>
    \/ /\ pc \in {"dir","claim","held"} /\ ~name
       /\ name' = TRUE /\ UNCHANGED <<pc,data,source>>
Next == Advance \/ Flush \/ (Terminal /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Advance)
Recoverable == source \/ (data /\ name)
Complete == <>Terminal
=======================================================================
