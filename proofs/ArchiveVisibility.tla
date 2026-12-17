---------------------- MODULE ArchiveVisibility ----------------------
EXTENDS Naturals, Sequences
CONSTANTS PrivateHeld, ClaimFirst

\* Regular named compression outputs, after preflight. Two writers, distinct
\* initially single-link inputs, one destination, one reader. 0 = absent,
\* 3 = old inode, 4 = unopened reader. The input namespaces are disjoint.
\* Successful exclusive staging gives each writer a private name (ArchiveSlots
\* covers contention). Local filesystem, no crashes, aliasing, inode reuse,
\* external changes to output/temp names, or in-place edits. Open pins an
\* inode. A replaced or unlinked inode can still be read through its fd.
W == {1,2}
Content(i) == <<i, i+3>>
VARIABLES pc, original, force, dst, tmp, data, log, fd, buf, src, held, attempt, before, recreated
vars == <<pc, original, force, dst, tmp, data, log, fd, buf, src, held, attempt, before, recreated>>
Init ==
    /\ original \in {0,3}
    /\ dst = original
    /\ force \in SUBSET W
    /\ tmp = {i \in W : original = 0 \/ i \in force}
    /\ pc = [i \in W |-> IF i \in tmp THEN "write" ELSE "failed"]
    /\ data = [i \in 1..3 |-> IF i = 3 THEN Content(3) ELSE <<>>]
    /\ src = "input" /\ held = "absent" /\ attempt = 0
    /\ before = src /\ recreated = FALSE
    /\ log = <<>>  \* history of successful renameat2 calls
    /\ fd = 4 /\ buf = <<>>

Go(i,s) == pc' = [pc EXCEPT ![i] = s]
Write(i) ==
    /\ pc[i] = "write"
    /\ data' = [data EXCEPT ![i] = Append(@, IF @ = <<>> THEN i ELSE i+3)]
    /\ Go(i, IF Len(data[i]) = 0 THEN "write" ELSE "finish")
    /\ UNCHANGED <<dst,tmp,log>>
Rename(i) ==
    /\ pc[i] = "rename"
    /\ i \in force \/ dst = 0
    /\ dst' = i /\ tmp' = tmp \ {i}
    /\ log' = Append(log,i)
    /\ Go(i,IF i = 1 THEN "stat" ELSE "kept")
    /\ UNCHANGED data
Stage(i) ==
    \/ Write(i) \/ Rename(i)
    \/ /\ pc[i] \in {"write","finish","rename"}
       /\ Go(i,"cleanup")  \* write, close, metadata or rename failed
       /\ UNCHANGED <<dst,tmp,data,log>>
    \/ /\ pc[i] = "finish"
       /\ Go(i,"rename") /\ UNCHANGED <<dst,tmp,data,log>>
    \/ /\ pc[i] = "cleanup"
       /\ tmp' \in {tmp, tmp \ {i}}  \* ignored unlink error can leak a sibling
       /\ Go(i,"failed") /\ UNCHANGED <<dst,data,log>>

\* Only writer 1 retires its input. The second writer competes for the
\* destination but keeps its independent input. PrivateHeld is a separate
\* assumption about the claimed input sibling, not the output staging name.
\* "other" is a different inode, "multiple" the original with an extra link.
\* before records what the source name denoted at claim. recreated records
\* creation of a new file under the source name after the successful rename.
Rebind ==
    \/ /\ pc[1] \in {"stat","claim"} /\ src = "input"
       /\ src' \in {"other","multiple"} /\ before' = src'
       /\ UNCHANGED <<pc,held,attempt,recreated>>
    \/ /\ pc[1] \in {"inspect","unlink","restore"} /\ src = "absent"
       /\ src' = "new" /\ recreated' = TRUE
       /\ UNCHANGED <<pc,held,attempt,before>>
    \* Relax only the private sibling assumption after the held stat.
    \/ /\ ~PrivateHeld /\ pc[1] = "unlink" /\ held = "input"
       /\ held' = "alien"
       /\ UNCHANGED <<pc,src,attempt,before,recreated>>
Claim ==
    /\ pc[1] = "claim"
    /\ IF ClaimFirst THEN
          \/ /\ attempt < 256  \* EEXIST only, occupied name never written
             /\ attempt' = attempt + 1 /\ UNCHANGED <<pc,src,held>>
          \/ /\ Go(1,"kept")  \* other error or exhaustion
             /\ attempt' = 0 /\ UNCHANGED <<src,held>>
          \/ /\ Go(1,"inspect") /\ attempt' = 0  \* free sibling
             /\ held' = src /\ src' = "absent"
       ELSE  \* Old protocol sensitivity check: unlink the original name.
          /\ Go(1, IF src = "other" THEN "lost" ELSE "removed")
          /\ src' = "absent" /\ attempt' = 0 /\ UNCHANGED held
Retire ==
    /\ UNCHANGED <<before,recreated>>
    /\ \/ /\ pc[1] = "stat" /\ src # "other"
          /\ Go(1,"claim") /\ attempt' = 1 /\ UNCHANGED <<src,held>>
       \/ /\ pc[1] = "stat" /\ Go(1,"kept")  \* mismatch or stat error
          /\ UNCHANGED <<src,held,attempt>>
       \/ Claim
       \/ /\ pc[1] = "inspect" /\ held = "input"  \* pinned id and nlink = 1
          /\ Go(1,"unlink") /\ UNCHANGED <<src,held,attempt>>
       \/ /\ pc[1] = "unlink"
          /\ Go(1, IF held = "input" THEN "removed" ELSE "lost")
          /\ held' = "absent" /\ UNCHANGED <<src,attempt>>
       \/ /\ pc[1] \in {"inspect","unlink"}  \* check failure or unlink error
          /\ Go(1,"restore") /\ UNCHANGED <<src,held,attempt>>
       \/ /\ pc[1] = "restore" /\ src = "absent"  \* RENAME_NOREPLACE
          /\ Go(1,"restored") /\ src' = held /\ held' = "absent" /\ UNCHANGED attempt
       \/ /\ pc[1] = "restore"  \* collision or other error: report held name
          /\ Go(1,"reported") /\ UNCHANGED <<src,held,attempt>>

Reader ==
    /\ UNCHANGED <<pc,dst,tmp,data,log>>
    /\ \/ /\ fd = 4 /\ fd' = dst /\ UNCHANGED buf
       \/ /\ fd \in 1..3 /\ Len(buf) < 2
          /\ buf' = Append(buf, data[fd][Len(buf)+1]) /\ UNCHANGED fd
Next ==
    /\ UNCHANGED <<original,force>>
    /\ \/ /\ UNCHANGED <<src,held,attempt,before,recreated>>
          /\ Reader \/ (/\ UNCHANGED <<fd,buf>> /\ \E i \in W : Stage(i))
       \/ /\ UNCHANGED <<dst,tmp,data,log,fd,buf>>
          /\ Rebind \/ Retire
Done == /\ \A i \in W : pc[i] \in {"failed","kept","reported","restored","removed"}
        /\ fd = 0 \/ Len(buf) = 2
\* Only completed runs may stop. Keep TLC deadlock checks enabled.
Step == Next \/ (Done /\ UNCHANGED vars)
Spec == Init /\ [][Step]_vars /\ WF_vars(Next)

Published == {log[k] : k \in 1..Len(log)}
Visibility ==
    /\ dst = IF log = <<>> THEN original ELSE log[Len(log)]
    /\ \A i \in Published : i \notin tmp /\ data[i] = Content(i)
    /\ \A i \in W : pc[i] \in {"write","finish","rename","cleanup"} => i \in tmp
Pinned ==
    /\ fd \in {4,original} \cup Published
    /\ IF fd \in 1..3 THEN buf = SubSeq(Content(fd),1,Len(buf)) ELSE buf = <<>>
NoReplace == \A k \in 1..Len(log) : log[k] \notin force => original = 0 /\ k = 1
\* Publication is historical: another replacing writer can later win, even
\* after a source was removed. There is no promise that both versions survive.
Retention ==
    /\ pc[1] # "lost"
    /\ 1 \notin Published => src = "input" /\ held = "absent"
    /\ recreated => src = "new"
    /\ pc[1] = "removed" => 1 \in Published /\ (~ClaimFirst \/ before = "input")
    /\ PrivateHeld => (pc[1] # "removed" => before \in {src,held})
Recovery ==
    /\ pc[1] = "reported" => held # "absent"
    /\ pc[1] = "restored" => src # "absent" /\ held = "absent"
    /\ pc[1] \in {"kept","removed"} => held = "absent"
    /\ (pc[1] = "claim") <=> (attempt \in 1..256)
Progress == <>Done
======================================================================
