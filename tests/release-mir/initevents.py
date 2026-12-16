"""Service and event-loop contracts."""
from graph_group import certify, check_layouts
import re
from abi import graph
from values import bodies


def signal_paths(blocks):
    """Check every branch and the ordered call arguments, using symbolic PID signs."""
    def visit(i, tests, calls, seen):
        if i in seen:
            raise ValueError("cyclic signal path")
        row = blocks[i]
        call = re.search(r"kill_process\(move (_\d+), (?:move|copy) _3\)", row)
        if call:
            calls += ({"_6": 1, "_11": -1}[call[1]],)
        if "kill_process(" in row and not call:
            raise ValueError(row)
        if row == "return;":
            yield tests, calls
            return
        branch = re.search(r"switchInt\(move (_\d+)\) -> \[0: bb(\d+), otherwise: bb(\d+)\];", row)
        if branch:
            for bit, dest in enumerate(branch.groups()[1:]):
                yield from visit(int(dest), tests+((branch[1], bit),), calls, seen | {i})
        else:
            dest, = re.findall(r"bb(\d+)", row)
            yield from visit(int(dest), tests, calls, seen | {i})

    for op in ("_4 = Le(copy _2, const 2_u32)", "_5 = Gt(copy _2, const 2147483647_u32)",
               "_6 = copy _2 as i32", "_7 = copy ((*_1).10: bool)", "_11 = Neg(copy _6)",
               "_10 = kill_process(move _11, copy _3)", "_9 = &_10", "_8 = core::result::Result",
               "::is_err(move _9)"):
        if sum(op in row for row in blocks) != 1:
            raise ValueError(op)
    low, high, adopted, failed = "_4", "_5", "_7", "_8"
    valid = ((low, 0), (high, 0))
    group = valid + ((adopted, 0),)
    if dict(visit(0, (), (), set())) != {
        ((low, 1),): (), ((low, 0), (high, 1)): (),
        valid + ((adopted, 1),): (1,),
        group + ((failed, 0),): (-1,), group + ((failed, 1),): (-1, 1),
    }:
        raise ValueError("unexpected signal recipients")


def validate(arch, files, out):
    crates = ("rust_init",)
    check_layouts(arch, out, crates, {
        "condition::Condition": "named kind blocking",
        "condition::Conditions": "named dynamic fixed current",
        "service::RunningService": "named config conditions notify_socket listen_fd log_in_fd log_out_fd notify_pipe_rd notify_pipe_bytes ready phase adopted_mainpid last_exit_code last_term_sig pid state restart_count current_delay order_index last_start dep_wait_since start_deadline stop_deadline manually_stopped pending_action",
        "supervisor::ServiceId": "tuple 0",
        "supervisor::NameTable": "named pool ids",
        "supervisor::PidIndex": "tuple 0",
        "supervisor::Supervisor": "named slots name_table pid_index sockets timers notify ctl_server ctl_dirty trigger_inotify_fd triggers_dirty watchdog_inotify config_inotify has_watchdogs log_pipes logger_targets logger_active poll_fds poll_tags poll_notifications poll_ids next_order_index parallel boot_announced shutdown_requested config_path config_fingerprint auto_reload status_dirty last_watchdog_check last_condition_check last_reload_check last_logrotate_check",
        "signal::ControlClient": "named stream peer_uid buf len accepted_at",
        "signal::ControlRequest": "named cmd peer_uid stream",
        "signal::ControlServer": "named listener path clients accept_cooldown_until",
        "logging::FileLog": "named path file",
        "logging::KernelLog": "named file window closed",
        "socket::SocketManager": "named listeners",
        "socket::SocketEntry": "named listener unix_path started cooldown",
        "timer::TimerEntry": "named config last_run",
        "timer::TimerManager": "named timers cron boot_time",
        "cron::Schedule": "named jobs last",
        "notify::NotifyEvent": "named service_name ready main_pid",
        "notify::NotifyManager": "named sockets",
    })
    names = ("conditionParse conditionCheck conditions serviceNew stopSignal killSignal signalPid validName "
             "hook setup start commandOption finish env exit insert new intern sorted bindControl allocate "
             "schedule register pipes pipeFilter prune closePipes drainChanges launch advance dependencies "
             "settled failed conflict conflictFilter reap processExit finalize cleanup applyEvents pollPipe "
             "step supervise poll timeout timeoutItem server dispatch stop startRequest restart "
             "pollConditions restarts triggers formatStatus writeStatus reloadCheck reload stopAll waitGroup "
             "reply bindAt nextTimeout deadline acceptPending collectReady writeFirst writeClosure reserve "
             "writeSecond init log registerSocket clearSockets triggered backoff newTimers addTimer sync "
             "wakeup wakeupItem tick readCron reloadCron tickCron registerNotify drainNotify unregister "
             "clearNotify").split()
    scope = "condition service supervisor signal logging socket timer cron notify".split()
    hits = certify(arch, out, files, "initevents", "InitEvents", "InitEventsConstants", crates, 64, names, ("readCron",), scope)
    path, = [p for p in files if p.name.startswith("rust_init-")]
    name = {s: pair[1] for (_, _, s), pair in hits.items()}
    for _, sig, body in bodies(path.read_text()):
        if name.get(sig) == "signalPid":
            signal_paths(graph(body).splitlines())
            return hits
    raise ValueError("missing signal paths")
