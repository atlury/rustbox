---- MODULE FlockAlarmRace ----
EXTENDS Naturals

CONSTANT BuggyMode

VARIABLES
    pc,             \* "init", "armed", "pre_check", "in_syscall", "eintr", "done_ok", "done_timeout"
    expired,        \* TIMEOUT_EXPIRED atomic bool
    timer_pending,  \* kernel ITIMER_REAL armed & still firing
    lock_busy       \* another process holds the file lock

vars == <<pc, expired, timer_pending, lock_busy>>

Init ==
    /\ pc = "init"
    /\ expired = FALSE
    /\ timer_pending = FALSE
    /\ lock_busy = TRUE

ArmTimer ==
    /\ pc = "init"
    /\ pc' = "armed"
    /\ timer_pending' = TRUE
    /\ UNCHANGED <<expired, lock_busy>>

\* Enter syscall loop: Fixed checks TIMEOUT_EXPIRED first; Buggy jumps straight into SYS_FLOCK
EnterLoop ==
    /\ pc = "armed"
    /\ IF BuggyMode
       THEN pc' = "in_syscall"
       ELSE pc' = "pre_check"
    /\ UNCHANGED <<expired, timer_pending, lock_busy>>

PreCheck ==
    /\ pc = "pre_check"
    /\ IF expired
       THEN pc' = "done_timeout"
       ELSE pc' = "in_syscall"
    /\ UNCHANGED <<expired, timer_pending, lock_busy>>

SyscallComplete ==
    /\ pc = "in_syscall"
    /\ ~lock_busy
    /\ pc' = "done_ok"
    /\ UNCHANGED <<expired, timer_pending, lock_busy>>

\* SIGALRM arrives asynchronously whenever timer_pending = TRUE.
\* In BuggyMode (it_interval = 0), timer_pending turns FALSE permanently on first fire!
\* In Fixed mode (it_interval = 10ms), timer stays pending to re-signal if missed before syscall.
AlarmFires ==
    /\ timer_pending
    /\ expired' = TRUE
    /\ timer_pending' = IF BuggyMode THEN FALSE ELSE TRUE
    /\ IF pc = "in_syscall"
       THEN pc' = "eintr"
       ELSE UNCHANGED pc
    /\ UNCHANGED lock_busy

HandleEintr ==
    /\ pc = "eintr"
    /\ IF expired
       THEN pc' = "done_timeout"
       ELSE pc' = IF BuggyMode THEN "in_syscall" ELSE "pre_check"
    /\ UNCHANGED <<expired, timer_pending, lock_busy>>

LockReleased ==
    /\ lock_busy
    /\ lock_busy' = FALSE
    /\ UNCHANGED <<pc, expired, timer_pending>>

Terminate ==
    /\ pc \in {"done_ok", "done_timeout"}
    /\ timer_pending' = FALSE
    /\ UNCHANGED <<pc, expired, lock_busy>>

Next ==
    \/ ArmTimer
    \/ EnterLoop
    \/ PreCheck
    \/ SyscallComplete
    \/ AlarmFires
    \/ HandleEintr
    \/ LockReleased
    \/ Terminate

Fairness ==
    /\ WF_vars(ArmTimer)
    /\ WF_vars(EnterLoop)
    /\ WF_vars(PreCheck)
    /\ WF_vars(HandleEintr)
    /\ WF_vars(AlarmFires)

Spec == Init /\ [][Next]_vars /\ Fairness

TypeOK ==
    /\ pc \in {"init", "armed", "pre_check", "in_syscall", "eintr", "done_ok", "done_timeout"}
    /\ expired \in BOOLEAN
    /\ timer_pending \in BOOLEAN
    /\ lock_busy \in BOOLEAN

\* No lost-wakeup hang: must eventually reach done_ok or done_timeout
Liveness == <>(pc \in {"done_ok", "done_timeout"})

====
