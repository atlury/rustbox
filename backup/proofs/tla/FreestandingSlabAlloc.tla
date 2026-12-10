---- MODULE FreestandingSlabAlloc ----
EXTENDS Naturals, FiniteSets

Threads == {"t1", "t2"}
Nodes == {1, 2, 3}

VARIABLES
    lock,           \* "free", "t1", "t2"
    free_set,       \* subset of Nodes on FREE_LISTS[cls]
    pc,             \* per thread: "idle", "alloc_spin", "alloc_crit", "holding", "free_spin", "free_crit"
    owned           \* per thread: subset of Nodes held by thread

vars == <<lock, free_set, pc, owned>>

Init ==
    /\ lock = "free"
    /\ free_set = Nodes
    /\ pc = [t \in Threads |-> "idle"]
    /\ owned = [t \in Threads |-> {}]

StartAlloc(t) ==
    /\ pc[t] = "idle"
    /\ owned[t] = {}
    /\ pc' = [pc EXCEPT ![t] = "alloc_spin"]
    /\ UNCHANGED <<lock, free_set, owned>>

AcquireAllocLock(t) ==
    /\ pc[t] = "alloc_spin"
    /\ lock = "free"
    /\ lock' = t
    /\ pc' = [pc EXCEPT ![t] = "alloc_crit"]
    /\ UNCHANGED <<free_set, owned>>

PopAndRelease(t, n) ==
    /\ pc[t] = "alloc_crit"
    /\ lock = t
    /\ n \in free_set
    /\ free_set' = free_set \ {n}
    /\ owned' = [owned EXCEPT ![t] = owned[t] \cup {n}]
    /\ lock' = "free"
    /\ pc' = [pc EXCEPT ![t] = "holding"]

StartFree(t) ==
    /\ pc[t] = "holding"
    /\ owned[t] /= {}
    /\ pc' = [pc EXCEPT ![t] = "free_spin"]
    /\ UNCHANGED <<lock, free_set, owned>>

AcquireFreeLock(t) ==
    /\ pc[t] = "free_spin"
    /\ lock = "free"
    /\ lock' = t
    /\ pc' = [pc EXCEPT ![t] = "free_crit"]
    /\ UNCHANGED <<free_set, owned>>

PushAndRelease(t, n) ==
    /\ pc[t] = "free_crit"
    /\ lock = t
    /\ n \in owned[t]
    /\ owned' = [owned EXCEPT ![t] = owned[t] \ {n}]
    /\ free_set' = free_set \cup {n}
    /\ lock' = "free"
    /\ pc' = [pc EXCEPT ![t] = "idle"]

Next ==
    \E t \in Threads :
        \/ StartAlloc(t)
        \/ AcquireAllocLock(t)
        \/ \E n \in Nodes : PopAndRelease(t, n)
        \/ StartFree(t)
        \/ AcquireFreeLock(t)
        \/ \E n \in Nodes : PushAndRelease(t, n)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ lock \in {"free", "t1", "t2"}
    /\ free_set \subseteq Nodes
    /\ \A t \in Threads : owned[t] \subseteq Nodes

InvDisjointOwnership ==
    /\ owned["t1"] \cap owned["t2"] = {}
    /\ (owned["t1"] \cup owned["t2"]) \cap free_set = {}

InvNoNodeLeak ==
    free_set \cup owned["t1"] \cup owned["t2"] = Nodes

====
