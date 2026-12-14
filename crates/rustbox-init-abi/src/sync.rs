//! Short critical sections in the event loop. Signal handlers use atomics only.
use core::{
    cell::UnsafeCell,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicBool, Ordering},
};

pub struct Mutex<T>(AtomicBool, UnsafeCell<T>);
// Only the guard can access the cell and it is never shared concurrently.
unsafe impl<T: Send> Sync for Mutex<T> {}
pub struct Guard<'a, T>(&'a Mutex<T>, core::marker::PhantomData<&'a mut T>);
impl<T> Mutex<T> {
    pub const fn new(v: T) -> Self {
        Self(AtomicBool::new(false), UnsafeCell::new(v))
    }
    pub fn lock(&self) -> Guard<'_, T> {
        while self
            .0
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.0.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
        Guard(self, core::marker::PhantomData)
    }
}
impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.0.1.get() }
    }
}
impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.0.1.get() }
    }
}
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        self.0.0.store(false, Ordering::Release)
    }
}
