---- MODULE SedCapture ----
EXTENDS Integers, Sequences, TLC

Groups == {0, 1}
Positions == 0..2
Kinds == {"unset", "open", "closed"}
Unset == [kind |-> "unset", lo |-> 0, hi |-> 0]
Descendants(g) == IF g = 0 THEN {1} ELSE {}

VARIABLES regs, trail, steps, last

vars == <<regs, trail, steps, last>>

TypeOK ==
  /\ regs \in [Groups -> [kind : Kinds, lo : Positions, hi : Positions]]
  /\ trail \in Seq([Groups -> [kind : Kinds, lo : Positions, hi : Positions]])
  /\ steps \in 0..6
  /\ last \in [kind : {"init", "open", "close", "unwind"}, group : Groups]

ClosedOrdered ==
  \A g \in Groups : regs[g].kind = "closed" => regs[g].lo <= regs[g].hi

OpenedDescendantsUnset ==
  last.kind = "open" =>
    \A d \in Descendants(last.group) : regs[d].kind = "unset"

Init ==
  /\ regs = [g \in Groups |-> Unset]
  /\ trail = <<>>
  /\ steps = 0
  /\ last = [kind |-> "init", group |-> 0]

Open(g, p) ==
  /\ steps < 6
  /\ regs' = [h \in Groups |->
        IF h = g THEN [kind |-> "open", lo |-> p, hi |-> p]
        ELSE IF h \in Descendants(g) THEN Unset
        ELSE regs[h]]
  /\ trail' = Append(trail, regs)
  /\ steps' = steps + 1
  /\ last' = [kind |-> "open", group |-> g]

Close(g, p) ==
  /\ steps < 6
  /\ regs[g].kind = "open"
  /\ regs[g].lo <= p
  /\ regs' = [h \in Groups |->
        IF h = g THEN [kind |-> "closed", lo |-> regs[g].lo, hi |-> p]
        ELSE regs[h]]
  /\ UNCHANGED trail
  /\ steps' = steps + 1
  /\ last' = [kind |-> "close", group |-> g]

Unwind ==
  /\ steps < 6
  /\ Len(trail) > 0
  /\ regs' = trail[Len(trail)]
  /\ trail' = SubSeq(trail, 1, Len(trail) - 1)
  /\ steps' = steps + 1
  /\ last' = [kind |-> "unwind", group |-> 0]

Next ==
  \/ \E g \in Groups, p \in Positions : Open(g, p)
  \/ \E g \in Groups, p \in Positions : Close(g, p)
  \/ Unwind
  \/ (steps = 6 /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars

====
