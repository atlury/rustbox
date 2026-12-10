---- MODULE TimeoutChildRace ----
EXTENDS Naturals

CONSTANT BuggyMode

VARIABLES
    sigchld_ignored,
    child,              \* "running", "exited", "reaped", "exec_failed"
    pipe_state,         \* "open", "errno_ready", "eof"
    parent_pc           \* "setup", "forked", "reading_pipe", "pidfd_open", "wait_child", "done_ok", "done_125", "done_127"

vars == <<sigchld_ignored, child, pipe_state, parent_pc>>

\* Parent could inherit SIGCHLD = SIG_IGN from caller shell
Init ==
    /\ sigchld_ignored \in BOOLEAN
    /\ child = "running"
    /\ pipe_state = "open"
    /\ parent_pc = "setup"

SetupFork ==
    /\ parent_pc = "setup"
    /\ sigchld_ignored' = IF BuggyMode THEN sigchld_ignored ELSE FALSE
    /\ parent_pc' = "reading_pipe"
    /\ UNCHANGED <<child, pipe_state>>

\* Child can either fail execvp (writing errno to O_CLOEXEC pipe) or exit fast
ChildFailExec ==
    /\ child = "running"
    /\ parent_pc = "reading_pipe"
    /\ pipe_state = "open"
    /\ child' = "exec_failed"
    /\ pipe_state' = "errno_ready"
    /\ UNCHANGED <<sigchld_ignored, parent_pc>>

ChildNormalExit ==
    /\ child = "running"
    /\ parent_pc \in {"reading_pipe", "pidfd_open"}
    /\ child' = "exited"
    /\ pipe_state' = IF pipe_state = "open" THEN "eof" ELSE pipe_state
    /\ UNCHANGED <<sigchld_ignored, parent_pc>>

\* If SIGCHLD is SIG_IGN, kernel auto-reaps exited child immediately!
KernelAutoReap ==
    /\ sigchld_ignored
    /\ child = "exited"
    /\ child' = "reaped"
    /\ UNCHANGED <<sigchld_ignored, pipe_state, parent_pc>>

ParentReadPipeErrno ==
    /\ parent_pc = "reading_pipe"
    /\ pipe_state = "errno_ready"
    /\ parent_pc' = "done_127"
    /\ UNCHANGED <<sigchld_ignored, child, pipe_state>>

\* In BuggyMode, EINTR while reading pipe breaks early and treats exec failure as pidfd_open
ParentReadPipeEintr ==
    /\ parent_pc = "reading_pipe"
    /\ pipe_state \in {"open", "errno_ready"}
    /\ parent_pc' = IF BuggyMode THEN "pidfd_open" ELSE "reading_pipe"
    /\ UNCHANGED <<sigchld_ignored, child, pipe_state>>

ParentReadPipeEof ==
    /\ parent_pc = "reading_pipe"
    /\ pipe_state = "eof"
    /\ parent_pc' = "pidfd_open"
    /\ UNCHANGED <<sigchld_ignored, child, pipe_state>>

ParentPidfdOpen ==
    /\ parent_pc = "pidfd_open"
    /\ IF child = "reaped"
       THEN parent_pc' = "done_125" \* ESRCH false error because kernel auto-reaped child
       ELSE parent_pc' = "wait_child"
    /\ UNCHANGED <<sigchld_ignored, child, pipe_state>>

ParentWaitChild ==
    /\ parent_pc = "wait_child"
    /\ IF child = "reaped"
       THEN parent_pc' = "done_125"
       ELSE IF child = "exec_failed"
            THEN parent_pc' = "done_ok"
            ELSE parent_pc' = "done_ok"
    /\ UNCHANGED <<sigchld_ignored, child, pipe_state>>

Done ==
    /\ parent_pc \in {"done_ok", "done_125", "done_127"}
    /\ UNCHANGED vars

Next ==
    \/ SetupFork
    \/ ChildFailExec
    \/ ChildNormalExit
    \/ KernelAutoReap
    \/ ParentReadPipeErrno
    \/ ParentReadPipeEintr
    \/ ParentReadPipeEof
    \/ ParentPidfdOpen
    \/ ParentWaitChild
    \/ Done

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ sigchld_ignored \in BOOLEAN
    /\ child \in {"running", "exited", "reaped", "exec_failed"}
    /\ pipe_state \in {"open", "errno_ready", "eof"}
    /\ parent_pc \in {"setup", "reading_pipe", "pidfd_open", "wait_child", "done_ok", "done_125", "done_127"}

\* Normal child exit never produces internal 125 error, and exec failure never returns done_ok
InvAccurateOutcome ==
    /\ (parent_pc = "done_125") => (child \notin {"exited", "reaped"})
    /\ (parent_pc = "done_ok") => (child /= "exec_failed")

====
