---------------------- MODULE ArchiveVisibility ----------------------
EXTENDS Naturals, Sequences
CONSTANT StableUnlink

\* Regular named compression outputs, after preflight. Two writers, distinct
\* single-link inputs, one destination, one reader. 0 = absent, 3 = old inode.
\* Successful exclusive staging gives each writer a private name (ArchiveSlots
\* covers contention). Local filesystem, no crashes, aliasing, inode reuse,
\* external changes to output/temp names, or in-place edits. Open pins an
\* inode. A replaced or unlinked inode can still be read through its fd.
W == {1,2}
Content(i) == <<i, i+3>>
VARIABLES pc, original, force, dst, tmp, data, src, log, fd, buf
vars == <<pc, original, force, dst, tmp, data, src, log, fd, buf>>
Init ==
    /\ original \in {0,3}
    /\ dst = original
    /\ force \in SUBSET W
    /\ tmp = {i \in W : original = 0 \/ i \in force}
    /\ pc = [i \in W |-> IF i \in tmp THEN "write" ELSE "failed"]
    /\ data = [i \in 1..3 |-> IF i = 3 THEN Content(3) ELSE <<>>]
    /\ src = [i \in W |-> "input"]
    /\ log = <<>>  \* history of successful renameat2 calls
    /\ fd = 4 /\ buf = <<>>

Go(i,s) == pc' = [pc EXCEPT ![i] = s]
Write(i) ==
    /\ pc[i] = "write"
    /\ data' = [data EXCEPT ![i] = Append(@, IF @ = <<>> THEN i ELSE i+3)]
    /\ Go(i, IF Len(data[i]) = 0 THEN "write" ELSE "finish")
    /\ UNCHANGED <<dst,tmp,src,log>>
Rename(i) ==
    /\ pc[i] = "rename"
    /\ i \in force \/ dst = 0
    /\ dst' = i /\ tmp' = tmp \ {i}
    /\ log' = Append(log,i)
    /\ Go(i,"stat")
    /\ UNCHANGED <<data,src>>
Stage(i) ==
    \/ Write(i) \/ Rename(i)
    \/ /\ pc[i] \in {"write","finish","rename"}
       /\ Go(i,"cleanup")  \* write, close, metadata or rename failed
       /\ UNCHANGED <<dst,tmp,data,src,log>>
    \/ /\ pc[i] = "finish"
       /\ Go(i,"rename") /\ UNCHANGED <<dst,tmp,data,src,log>>
    \/ /\ pc[i] = "cleanup"
       /\ tmp' \in {tmp, tmp \ {i}}  \* ignored unlink error can leak a sibling
       /\ Go(i,"failed") /\ UNCHANGED <<dst,data,src,log>>

\* Identity check and unlink are separate syscalls. An external rebind
\* before stat is observable. Assume stability from the last successful stat
\* through unlink to exclude removal of an unrelated replacement.
Source(i) ==
    /\ UNCHANGED <<dst,tmp,data,log>>
    /\ \/ /\ src[i] = "input"
          /\ pc[i] = "stat" \/ (~StableUnlink /\ pc[i] = "unlink")
          /\ src' = [src EXCEPT ![i] = "other"] /\ UNCHANGED pc
       \/ /\ pc[i] = "stat" /\ src[i] = "input"
          /\ Go(i,"unlink") /\ UNCHANGED src
       \/ /\ pc[i] = "stat"  \* keep, changed or stat error
          /\ Go(i,"kept") /\ UNCHANGED src
       \/ /\ pc[i] = "unlink"
          /\ Go(i,"unlinkError") /\ UNCHANGED src
       \/ /\ pc[i] = "unlink"
          /\ src' = [src EXCEPT ![i] = "absent"]
          /\ Go(i, IF src[i] = "input" THEN "removed" ELSE "lost")

Reader ==
    /\ UNCHANGED <<pc,dst,tmp,data,src,log>>
    /\ \/ /\ fd = 4 /\ fd' = dst /\ UNCHANGED buf
       \/ /\ fd \in 1..3 /\ Len(buf) < 2
          /\ buf' = Append(buf, data[fd][Len(buf)+1]) /\ UNCHANGED fd
Next ==
    /\ UNCHANGED <<original,force>>
    /\ Reader \/ (/\ UNCHANGED <<fd,buf>>
                  /\ \E i \in W : Stage(i) \/ Source(i))
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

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
Retention == \A i \in W :
    /\ pc[i] # "lost"
    /\ (src[i] = "absent") <=> (pc[i] = "removed")
    /\ i \notin Published => src[i] = "input"
    /\ pc[i] = "unlinkError" => i \in Published /\ src[i] # "absent"
Progress == <>(/\ \A i \in W : pc[i] \in {"failed","kept","unlinkError","removed"}
               /\ fd = 0 \/ Len(buf) = 2)
======================================================================
