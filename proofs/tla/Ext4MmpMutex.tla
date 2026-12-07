---- MODULE Ext4MmpMutex ----
EXTENDS Naturals

CONSTANT BuggyMode

Nodes == {"c1", "c2"}

VARIABLES
    blk_seq,        \* "CLEAN", "FSCK", "ACTIVE1", "ACTIVE2"
    blk_owner,      \* "none", "c1", "c2", "mnt"
    pc,             \* per node: "idle", "checked", "wrote", "crit", "aborted"
    cmp_owner,      \* per node: recorded mmp_cmp owner snapshot
    mount_active    \* whether kernel mount currently holds the FS

vars == <<blk_seq, blk_owner, pc, cmp_owner, mount_active>>

Init ==
    /\ blk_seq \in {"CLEAN", "ACTIVE1"}
    /\ blk_owner = IF blk_seq = "CLEAN" THEN "none" ELSE "mnt"
    /\ pc = [n \in Nodes |-> "idle"]
    /\ cmp_owner = [n \in Nodes |-> "none"]
    /\ mount_active = (blk_seq = "ACTIVE1")

\* Kernel mount advances its live MMP sequence from ACTIVE1 -> ACTIVE2
MountHeartbeat ==
    /\ mount_active
    /\ blk_seq = "ACTIVE1"
    /\ blk_seq' = "ACTIVE2"
    /\ blk_owner' = "mnt"
    /\ UNCHANGED <<pc, cmp_owner, mount_active>>

\* e2fsck phase 1: read MMP seq; if CLEAN proceed, if ACTIVE re-read unless BuggyMode
CheckMmp(n) ==
    /\ pc[n] = "idle"
    /\ blk_seq /= "FSCK"
    /\ IF blk_seq = "CLEAN"
       THEN pc' = [pc EXCEPT ![n] = "checked"]
       ELSE IF BuggyMode
            THEN pc' = [pc EXCEPT ![n] = "checked"]
            ELSE pc' = [pc EXCEPT ![n] = "aborted"]
    /\ UNCHANGED <<blk_seq, blk_owner, cmp_owner, mount_active>>

\* e2fsck phase 2: write FSCK + own nodename tag.
\* In Fixed mode, kernel O_EXCL / flock guarantees blk_seq is still CLEAN when e2fsck commits write unless overwritten mid-window.
WriteFsck(n) ==
    /\ pc[n] = "checked"
    /\ IF ~BuggyMode /\ blk_seq = "FSCK"
       THEN /\ pc' = [pc EXCEPT ![n] = "aborted"]
            /\ UNCHANGED <<blk_seq, blk_owner>>
       ELSE /\ blk_seq' = "FSCK"
            /\ blk_owner' = n
            /\ pc' = [pc EXCEPT ![n] = "wrote"]
    /\ UNCHANGED <<cmp_owner, mount_active>>

\* e2fsck phase 3: read back written MMP block.
\* BuggyMode blindly stores cmp_owner := blk_owner without verifying blk_owner = n!
VerifyAndEnter(n) ==
    /\ pc[n] = "wrote"
    /\ IF BuggyMode
       THEN /\ cmp_owner' = [cmp_owner EXCEPT ![n] = blk_owner]
            /\ pc' = [pc EXCEPT ![n] = "crit"]
       ELSE IF blk_seq = "FSCK" /\ blk_owner = n
            THEN /\ cmp_owner' = [cmp_owner EXCEPT ![n] = n]
                 /\ pc' = [pc EXCEPT ![n] = "crit"]
            ELSE /\ pc' = [pc EXCEPT ![n] = "aborted"]
                 /\ UNCHANGED cmp_owner
    /\ UNCHANGED <<blk_seq, blk_owner, mount_active>>

\* e2fsck mmp_stop: only clear to CLEAN if on-disk block still matches cmp_owner
StopMmp(n) ==
    /\ pc[n] = "crit"
    /\ IF blk_seq = "FSCK" /\ blk_owner = cmp_owner[n]
       THEN /\ blk_seq' = "CLEAN"
            /\ blk_owner' = "none"
       ELSE UNCHANGED <<blk_seq, blk_owner>>
    /\ pc' = [pc EXCEPT ![n] = "idle"]
    /\ cmp_owner' = [cmp_owner EXCEPT ![n] = "none"]
    /\ UNCHANGED mount_active

Done ==
    /\ \A n \in Nodes : pc[n] \in {"idle", "aborted"}
    /\ UNCHANGED vars

Next ==
    \/ MountHeartbeat
    \/ \E n \in Nodes : CheckMmp(n) \/ WriteFsck(n) \/ VerifyAndEnter(n) \/ StopMmp(n)
    \/ Done

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ blk_seq \in {"CLEAN", "FSCK", "ACTIVE1", "ACTIVE2"}
    /\ blk_owner \in {"none", "c1", "c2", "mnt"}
    /\ \A n \in Nodes : pc[n] \in {"idle", "checked", "wrote", "crit", "aborted"}
    /\ \A n \in Nodes : cmp_owner[n] \in {"none", "c1", "c2", "mnt"}
    /\ mount_active \in BOOLEAN

\* An e2fsck in crit always has valid ownership matching both disk block and mmp_cmp, never overlapping an active mount
InvMmpIntegrity ==
    \A n \in Nodes :
        (pc[n] = "crit") =>
            (/\ ~mount_active
             /\ cmp_owner[n] = n
             /\ blk_owner = n
             /\ blk_seq = "FSCK")

====
