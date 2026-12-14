//! A bounded native batch. Only owned, Send data crosses the pthread boundary.
use alloc::{boxed::Box, vec::Vec};
use core::{ffi::c_void, mem::MaybeUninit, ptr};

struct Task<I, O>(fn(I) -> O, I);

extern "C" fn run<I: Send + 'static, O: Send + 'static>(raw: *mut c_void) -> *mut c_void {
    // SAFETY: map transfers this exact Box once on successful creation.
    let Task(f, input) = *unsafe { Box::from_raw(raw.cast::<Task<I, O>>()) };
    Box::into_raw(Box::new(f(input))).cast()
}

pub fn available() -> usize {
    // SAFETY: sysconf takes no pointers.
    (unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) }).max(1) as usize
}

pub fn map<I: Send + 'static, O: Send + 'static>(mut inputs: Vec<I>, f: fn(I) -> O) -> Result<Vec<O>, i32> {
    if inputs.len() > 8 {
        return Err(libc::EINVAL);
    }
    if inputs.len() <= 1 {
        return Ok(inputs.into_iter().map(f).collect());
    }
    let total = inputs.len();
    let local_input = inputs.pop().unwrap();
    let mut handles = Vec::with_capacity(inputs.len());
    let mut out = Vec::with_capacity(total);
    let mut error = None;
    let mut attr = MaybeUninit::uninit();
    // SAFETY: attr has the libc layout. Initialize before use, destroy once.
    unsafe {
        let rc = libc::pthread_attr_init(attr.as_mut_ptr());
        if rc != 0 {
            return Err(rc);
        }
        let rc = libc::pthread_attr_setstacksize(attr.as_mut_ptr(), 2 << 20);
        if rc != 0 {
            libc::pthread_attr_destroy(attr.as_mut_ptr());
            return Err(rc);
        }
        for input in inputs {
            let raw = Box::into_raw(Box::new(Task(f, input)));
            let mut id = MaybeUninit::uninit();
            let rc = libc::pthread_create(id.as_mut_ptr(), attr.as_ptr(), run::<I, O>, raw.cast());
            if rc != 0 {
                // No worker started. Reclaim its task and join all earlier workers.
                drop(Box::from_raw(raw));
                error = Some(rc);
                break;
            }
            handles.push(id.assume_init());
        }
        libc::pthread_attr_destroy(attr.as_mut_ptr());
    }
    let local_out = (error.is_none()).then(|| f(local_input));
    for id in handles {
        let mut result = ptr::null_mut();
        // SAFETY: each successful create yields one joinable handle. The worker
        // transfers its Box<O> to this thread only through a successful join.
        let rc = unsafe { libc::pthread_join(id, &mut result) };
        if rc != 0 {
            error = Some(rc);
        } else if result.is_null() || result as usize == usize::MAX {
            error = Some(libc::ECANCELED);
        } else {
            out.push(*unsafe { Box::from_raw(result.cast::<O>()) });
        }
    }
    if let Some(item) = local_out {
        out.push(item);
    }
    error.map_or(Ok(out), Err)
}
