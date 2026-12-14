










#[cfg(all(feature = "multicore", not(target_arch = "wasm32")))]
mod imp {





    pub fn num_threads() -> usize {
        let detected = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, 64);
        if let Some(cap) = thread_cap() {
            detected.min(cap).max(1)
        } else {
            detected
        }
    }

    #[cfg(feature = "std")]
    fn thread_cap() -> Option<usize> {
        std::env::var("HALO2_THREADS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|v| *v >= 1)
    }

    #[cfg(not(feature = "std"))]
    fn thread_cap() -> Option<usize> {
        None
    }


    pub fn join<A, B, RA, RB>(a: A, b: B) -> (RA, RB)
    where
        A: FnOnce() -> RA + Send,
        B: FnOnce() -> RB + Send,
        RA: Send,
        RB: Send,
    {
        std::thread::scope(|s| {
            let ha = s.spawn(a);
            let rb = b();
            let ra = match ha.join() {
                Ok(v) => v,
                Err(e) => std::panic::resume_unwind(e),
            };
            (ra, rb)
        })
    }


    pub struct Scope<'scope, 'env> {
        inner: &'scope std::thread::Scope<'scope, 'env>,
    }

    impl<'scope, 'env> Scope<'scope, 'env> {

        pub fn spawn<F, R>(&self, f: F) -> std::thread::ScopedJoinHandle<'_, R>
        where
            F: FnOnce() -> R + Send + 'env,
            R: Send + 'env,
        {
            self.inner.spawn(f)
        }


        pub fn join<R>(handle: std::thread::ScopedJoinHandle<'_, R>) -> R {
            match handle.join() {
                Ok(v) => v,
                Err(e) => std::panic::resume_unwind(e),
            }
        }
    }



    pub fn scope<'env, F, R>(f: F) -> R
    where
        F: FnOnce(&Scope<'_, 'env>) -> R,
    {
        std::thread::scope(|s| f(&Scope { inner: s }))
    }
}

#[cfg(not(all(feature = "multicore", not(target_arch = "wasm32"))))]
mod imp {

    pub fn num_threads() -> usize {
        1
    }


    pub fn join<A, B, RA, RB>(a: A, b: B) -> (RA, RB)
    where
        A: FnOnce() -> RA + Send,
        B: FnOnce() -> RB + Send,
        RA: Send,
        RB: Send,
    {
        (a(), b())
    }


    pub struct Scope<'env> {
        _marker: core::marker::PhantomData<&'env ()>,
    }


    pub struct Joined<R> {
        value: Option<R>,
    }

    impl<'env> Scope<'env> {

        pub fn spawn<F, R>(&'env self, f: F) -> Joined<R>
        where
            F: FnOnce() -> R + Send + 'env,
            R: Send + 'env,
        {
            Joined { value: Some(f()) }
        }


        pub fn join<R>(handle: Joined<R>) -> R {

            handle.value.expect("multicore sequential handle")
        }
    }


    pub fn scope<'env, F, R>(f: F) -> R
    where
        F: FnOnce(&Scope<'env>) -> R,
    {
        f(&Scope {
            _marker: core::marker::PhantomData,
        })
    }
}

pub use imp::{join, num_threads, scope, Scope};

#[cfg(feature = "alloc")]









pub fn par_chunks_mut<T, F>(values: &mut [T], chunk: usize, f: F)
where
    T: Send,
    F: Fn(usize, &mut [T]) + Sync,
{
    if chunk == 0 || values.is_empty() {
        return;
    }
    scope(|s| {
        let mut handles = alloc::vec::Vec::new();
        for (index, part) in values.chunks_mut(chunk).enumerate() {
            let f = &f;
            handles.push(s.spawn(move || f(index * chunk, part)));
        }
        for handle in handles {
            Scope::join(handle);
        }
    });
}


#[cfg(not(all(feature = "multicore", not(target_arch = "wasm32"))))]
pub use imp::Joined;
