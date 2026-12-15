//! Resize only regular inodes and create only explicitly named missing leaves.
use super::{entries::EXCLUSIVE, removal::part};
use crate::{Fd, errno, sandbox};
use alloc::{ffi::CString, string::String, vec::Vec};

enum Target {
    Open(Fd),
    Missing(Fd, CString),
}

pub struct Resize {
    targets: Vec<Result<Target, i32>>,
    order: Vec<usize>,
}

impl Resize {
    pub fn prepare(names: &[&[u8]], create: bool) -> Result<Self, String> {
        Self::prepare_for(names,create,false,false,&[])
    }
    pub fn shuffle(output: Option<&[u8]>) -> Result<Self,String> {
        Self::prepare_for(output.as_slice(),true,true,true,&[])
    }
    pub fn text_output(name:&[u8],inputs:&[crate::stream::Operand])->Result<Self,String>{
        let pins=inputs.iter().filter_map(crate::stream::Operand::pin).collect::<Vec<_>>();
        Self::prepare_for(&[name],true,true,false,&pins)
    }
    fn prepare_for(names:&[&[u8]], create:bool, write:bool, entropy:bool, reads:&[&Fd]) -> Result<Self,String> {
        let mut targets = Vec::new();
        let mut order = Vec::new();
        let mut pending: Vec<((u64, u64, CString), usize)> = Vec::new();
        for &name in names {
            let result = match super::attributes::pin_operand(name, true) {
                Ok(pin) => (|| {
                    let st = pin.metadata()?;
                    if st.st_mode & libc::S_IFMT != libc::S_IFREG {
                        return Err(libc::EINVAL);
                    }
                    let p = crate::proc_fd_cstr(pin.0.0);
                    let fd = unsafe { libc::open(p.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
                    if fd < 0 {
                        Err(errno())
                    } else {
                        Ok(Target::Open(Fd(fd)))
                    }
                })(),
                Err(libc::ENOENT) if create => match part(name) {
                    Ok((dir, leaf)) => {
                        let st = crate::stat(dir.0)?;
                        let key = (st.st_dev, st.st_ino, leaf.clone());
                        match pending.binary_search_by(|(k, _)| k.cmp(&key)) {
                            Ok(pos) => {
                                order.push(pending[pos].1);
                                continue;
                            }
                            Err(pos) => pending.insert(pos, (key, targets.len())),
                        }
                        Ok(Target::Missing(dir, leaf))
                    }
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            };
            order.push(targets.len());
            targets.push(result);
        }
        let dirs = targets
            .iter()
            .filter_map(|t| match t {
                Ok(Target::Missing(d, _)) => Some(d),
                _ => None,
            })
            .collect::<Vec<_>>();
        sandbox::for_resize(&dirs,write,entropy,reads)?;
        Ok(Self { targets, order })
    }
    pub fn descriptor(&mut self, index: usize) -> Result<i32, i32> {
        let target = self
            .order
            .get(index)
            .and_then(|i| self.targets.get_mut(*i))
            .ok_or(libc::EINVAL)?;
        if let Ok(Target::Missing(dir, leaf)) = target {
            let fd = unsafe {
                libc::syscall(libc::SYS_openat, dir.0, leaf.as_ptr(), EXCLUSIVE, 0o666u32) as i32
            };
            if fd < 0 {
                return Err(errno());
            }
            *target = Ok(Target::Open(Fd(fd)));
        }
        match target {
            Ok(Target::Open(fd)) => Ok(fd.0),
            Err(e) => Err(*e),
            _ => Err(libc::EIO),
        }
    }
    pub fn finish(self) -> Result<(), i32> {
        let mut result = Ok(());
        for target in self.targets.into_iter().flatten() {
            if let Target::Open(fd) = target {
                let fd = core::mem::ManuallyDrop::new(fd);
                if unsafe { libc::close(fd.0) } < 0 {
                    result = Err(errno());
                }
            }
        }
        result
    }
}

pub enum Entropy { Kernel, Zero, Input(crate::stream::Reader) }
impl Entropy {
    pub fn open(name: Option<&[u8]>) -> Result<Self,String> {
        let Some(name)=name else {return Ok(Self::Kernel);};
        let pin=super::attributes::pin_operand(name,true).map_err(|e|alloc::format!("random source: Linux errno {e}"))?;
        let st=pin.metadata().map_err(|e|alloc::format!("random source: Linux errno {e}"))?;
        if st.st_mode & libc::S_IFMT == libc::S_IFCHR {
            if st.st_rdev == libc::makedev(1,5) {return Ok(Self::Zero);}
            if st.st_rdev == libc::makedev(1,8) || st.st_rdev==libc::makedev(1,9) {return Ok(Self::Kernel);}
        }
        if st.st_mode & libc::S_IFMT != libc::S_IFREG && st.st_mode & libc::S_IFMT != libc::S_IFIFO {
            return Err("invalid random source type".into());
        }
        Ok(Self::Input(crate::stream::reopen(&pin.0)?))
    }
}
