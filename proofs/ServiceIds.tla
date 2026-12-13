-------------------------- MODULE ServiceIds --------------------------
EXTENDS Naturals, FiniteSets
\* Two invocations with identical declarations and at most one interruption
\* each. Each changed file has one old and one new version. Directory sync
\* is assumed effective. Model process exit between successful renames.
Writers == {1, 2}
Files == <<"gshadow", "group", "shadow", "passwd">>
VARIABLES owner, disk, next, done, stopped
vars == <<owner, disk, next, done, stopped>>
Init == /\ owner = 0 /\ disk = {} /\ next = 1
        /\ done = {} /\ stopped = {}
Acquire(w) == /\ owner = 0 /\ w \notin done
              /\ owner' = w /\ next' = Cardinality(disk) + 1
              /\ UNCHANGED <<disk, done, stopped>>
Publish == /\ owner # 0 /\ next <= 4
           /\ disk' = disk \cup {Files[next]} /\ next' = next + 1
           /\ UNCHANGED <<owner, done, stopped>>
Exit == /\ owner # 0 /\ owner' = 0 /\ UNCHANGED <<disk, next>>
        /\ \/ /\ next = 5 /\ done' = done \cup {owner} /\ UNCHANGED stopped
           \/ /\ owner \notin stopped /\ stopped' = stopped \cup {owner}
              /\ UNCHANGED done
Next == (\E w \in Writers : Acquire(w)) \/ Publish \/ Exit
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Ordered == /\ ("group" \in disk => "gshadow" \in disk)
           /\ ("passwd" \in disk => {"group","shadow"} \subseteq disk)
           /\ (done # {} => Cardinality(disk) = 4)
NoRewrite == [][(owner # 0 /\ next <= 4) => Files[next] \notin disk]_vars
Recovered == <> (done = Writers)
======================================================================
