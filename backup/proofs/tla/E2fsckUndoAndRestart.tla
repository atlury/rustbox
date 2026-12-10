---- MODULE E2fsckUndoAndRestart ----
EXTENDS Naturals

CONSTANT BuggyMode

MaxInner == 12
MaxOuter == 8
Blocks == {1, 2}

VARIABLES
    disk,               \* [Blocks -> {"orig", "mod1", "mod2"}]
    undo_log,           \* [Blocks -> {"none", "orig"}] (records first original value only)
    target_blk,         \* exact block locked for the current record_write + pwrite_dev pair
    inner_restarts,
    outer_restarts,
    relocate_needed,
    pass0_restart_req,
    step_pc,            \* "record_undo", "write_disk", "restart_inner", "restart_outer", "crashed", "aborted", "done"
    restored

vars == <<disk, undo_log, target_blk, inner_restarts, outer_restarts, relocate_needed, pass0_restart_req, step_pc, restored>>

Init ==
    /\ disk = [b \in Blocks |-> "orig"]
    /\ undo_log = [b \in Blocks |-> "none"]
    /\ target_blk = 1
    /\ inner_restarts = 0
    /\ outer_restarts = 0
    /\ relocate_needed \in BOOLEAN
    /\ pass0_restart_req \in BOOLEAN
    /\ step_pc = "record_undo"
    /\ restored = FALSE

\* Write-ahead undo log: Fixed records old block before pwrite_dev; Buggy may skip WAL on direct write
RecordUndo(b) ==
    /\ step_pc = "record_undo"
    /\ target_blk' = b
    /\ IF BuggyMode
       THEN /\ step_pc' = "write_disk"   \* skips undo_log!
            /\ UNCHANGED undo_log
       ELSE /\ undo_log' = [undo_log EXCEPT ![b] = IF undo_log[b] = "none" THEN disk[b] ELSE undo_log[b]]
            /\ step_pc' = "write_disk"
    /\ UNCHANGED <<disk, inner_restarts, outer_restarts, relocate_needed, pass0_restart_req, restored>>

WriteDisk(val) ==
    /\ step_pc = "write_disk"
    /\ val \in {"mod1", "mod2"}
    /\ disk' = [disk EXCEPT ![target_blk] = val]
    /\ IF relocate_needed /\ (BuggyMode \/ inner_restarts < MaxInner)
       THEN step_pc' = "restart_inner"
       ELSE IF pass0_restart_req /\ (BuggyMode \/ outer_restarts < MaxOuter)
            THEN step_pc' = "restart_outer"
            ELSE IF relocate_needed \/ pass0_restart_req
                 THEN step_pc' = "aborted"
                 ELSE step_pc' = "done"
    /\ UNCHANGED <<undo_log, target_blk, inner_restarts, outer_restarts, relocate_needed, pass0_restart_req, restored>>

\* BuggyMode caps inner_restarts = 14 but outer_restarts has no bound and keeps resetting inner_restarts!
DoInnerRestart ==
    /\ step_pc = "restart_inner"
    /\ IF ~BuggyMode /\ inner_restarts >= MaxInner
       THEN /\ step_pc' = "aborted"
            /\ UNCHANGED <<inner_restarts, outer_restarts>>
       ELSE IF inner_restarts <= 13
            THEN /\ inner_restarts' = inner_restarts + 1
                 /\ step_pc' = "record_undo"
                 /\ UNCHANGED outer_restarts
            ELSE /\ step_pc' = "restart_outer"
                 /\ UNCHANGED <<inner_restarts, outer_restarts>>
    /\ UNCHANGED <<disk, undo_log, target_blk, relocate_needed, pass0_restart_req, restored>>

DoOuterRestart ==
    /\ step_pc = "restart_outer"
    /\ IF BuggyMode
       THEN /\ IF outer_restarts <= MaxOuter + 1
               THEN /\ outer_restarts' = outer_restarts + 1
                    /\ inner_restarts' = 0
                    /\ step_pc' = "record_undo"
               ELSE /\ step_pc' = "aborted"
                    /\ UNCHANGED <<outer_restarts, inner_restarts>>
       ELSE IF outer_restarts < MaxOuter
            THEN /\ outer_restarts' = outer_restarts + 1
                 /\ inner_restarts' = 0
                 /\ step_pc' = "record_undo"
            ELSE /\ step_pc' = "aborted"
                 /\ UNCHANGED <<outer_restarts, inner_restarts>>
    /\ UNCHANGED <<disk, undo_log, target_blk, relocate_needed, pass0_restart_req, restored>>

Crash ==
    /\ step_pc \in {"record_undo", "write_disk", "restart_inner", "restart_outer"}
    /\ step_pc' = "crashed"
    /\ UNCHANGED <<disk, undo_log, target_blk, inner_restarts, outer_restarts, relocate_needed, pass0_restart_req, restored>>

ReplayUndo ==
    /\ step_pc = "crashed"
    /\ ~restored
    /\ disk' = [b \in Blocks |-> IF undo_log[b] /= "none" THEN undo_log[b] ELSE disk[b]]
    /\ restored' = TRUE
    /\ UNCHANGED <<undo_log, target_blk, inner_restarts, outer_restarts, relocate_needed, pass0_restart_req, step_pc>>

Terminate ==
    /\ step_pc \in {"aborted", "done"} \/ (step_pc = "crashed" /\ restored)
    /\ UNCHANGED vars

Next ==
    \/ \E b \in Blocks : RecordUndo(b)
    \/ \E v \in {"mod1", "mod2"} : WriteDisk(v)
    \/ DoInnerRestart
    \/ DoOuterRestart
    \/ Crash
    \/ ReplayUndo
    \/ Terminate

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ disk \in [Blocks -> {"orig", "mod1", "mod2"}]
    /\ undo_log \in [Blocks -> {"none", "orig"}]
    /\ target_blk \in Blocks
    /\ inner_restarts \in 0..15
    /\ outer_restarts \in 0..(MaxOuter + 2)
    /\ step_pc \in {"record_undo", "write_disk", "restart_inner", "restart_outer", "crashed", "aborted", "done"}
    /\ restored \in BOOLEAN

InvBoundedRestarts ==
    /\ inner_restarts <= MaxInner
    /\ outer_restarts <= MaxOuter

InvCrashUndoRestoresOriginalDisk ==
    (step_pc = "crashed" /\ restored) => (\A b \in Blocks : disk[b] = "orig")

====
