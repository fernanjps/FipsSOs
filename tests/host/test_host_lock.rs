#![forbid(unsafe_code)]

pub struct SpinLock<T>(std::sync::Mutex<T>);
impl<T> SpinLock<T> {
    pub const fn new(val: T) -> Self {
        Self(std::sync::Mutex::new(val))
    }
    pub fn try_lock(&self) -> Option<impl core::ops::DerefMut<Target = T> + '_> {
        self.0.try_lock().ok()
    }
    pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}
