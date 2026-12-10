import Std.Tactic.BVDecide

namespace RustboxCore.UtilLinuxMinixClock

/-- Encode a clock file descriptor as a POSIX dynamic `clockid_t` (`(~fd << 3) | 3`). -/
def fdToClockId (fd : BitVec 32) : BitVec 32 :=
  ((~~~fd) <<< 3) ||| 3#32

/-- Decode the file descriptor encoded inside a dynamic `clockid_t` (`(~clk) >>> 3`). -/
def clockIdToFd (clk : BitVec 32) : BitVec 32 :=
  (~~~clk) >>> 3

/-- Build a Linux seccomp `SECCOMP_RET_ERRNO | errno` filter action word (`0x00050000 | (err & 0xffff)`). -/
def seccompRetErrno (err : BitVec 32) : BitVec 32 :=
  0x00050000#32 ||| (err &&& 0x0000ffff#32)

/-- Extract the 16-bit errno payload from a seccomp filter return word. -/
def seccompErrnoData (ret : BitVec 32) : BitVec 32 :=
  ret &&& 0x0000ffff#32

/-- Extract the upper 16-bit seccomp action class. -/
def seccompActionClass (ret : BitVec 32) : BitVec 32 :=
  ret &&& 0xffff0000#32

/-- Number of 1024-byte Minix blocks required for `count` bitmap bits (`(count + 8191) >> 13`). -/
def minixMapBlocks (count : BitVec 32) : BitVec 32 :=
  (count + 8191#32) >>> 13

theorem fd_clockid_roundtrip (fd : BitVec 32)
    (h : fd <= 0x1fffffff#32) :
    clockIdToFd (fdToClockId fd) = fd := by
  unfold clockIdToFd fdToClockId at *
  bv_decide

theorem fd_clockid_tag (fd : BitVec 32) :
    (fdToClockId fd &&& 7#32) = 3#32 := by
  unfold fdToClockId
  bv_decide

theorem seccomp_errno_roundtrip (err : BitVec 32)
    (h : err <= 0xffff#32) :
    seccompErrnoData (seccompRetErrno err) = err := by
  unfold seccompErrnoData seccompRetErrno at *
  bv_decide

theorem seccomp_errno_action (err : BitVec 32) :
    seccompActionClass (seccompRetErrno err) = 0x00050000#32 := by
  unfold seccompActionClass seccompRetErrno
  bv_decide

theorem minixMapBlocks_zero :
    minixMapBlocks 0#32 = 0#32 := by
  unfold minixMapBlocks
  bv_decide

theorem minixMapBlocks_covers (count : BitVec 32)
    (h : count <= 0x0fff0000#32) :
    (minixMapBlocks count <<< 13) >= count := by
  unfold minixMapBlocks at *
  bv_decide

end RustboxCore.UtilLinuxMinixClock
