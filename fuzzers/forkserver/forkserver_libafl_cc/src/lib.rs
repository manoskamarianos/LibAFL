use libafl_bolts::shmem::{ShMemProvider, StdShMemProvider};
use libafl_targets::{
    map_input_shared_memory, map_shared_memory, map_syscalls_shared_memory, start_forkserver,
    MaybePersistentForkserverParent,
};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use libafl_targets::PtraceSyscallForkserverParent;

#[no_mangle]
pub extern "C" fn libafl_start_forkserver() {
    let mut shm_provider = match StdShMemProvider::new() {
        Ok(shm_provider) => shm_provider,
        Err(err) => {
            eprintln!("Forkserver failed to create shared memory provider: {err}");
            std::process::exit(1);
        }
    };

    // Map shared memory region for the edge coverage map
    if let Err(err) = map_shared_memory(&mut shm_provider) {
        eprintln!("Forkserver failed to create edge map: {err}");
        std::process::exit(1);
    }
    // Map shared memory region for input and its len
    if let Err(err) = map_input_shared_memory(&mut shm_provider) {
        eprintln!("Forkserver failed to create input map: {err}");
        std::process::exit(1);
    }

    // If the ptrace syscall mode is enabled, also map the syscall coverage map.
    if std::env::var("AFL_SYSCALL_PTRACE").as_deref() == Ok("1") {
        if let Err(err) = map_syscalls_shared_memory(&mut shm_provider) {
            eprintln!("Forkserver failed to create syscall map: {err}");
            std::process::exit(1);
        }
    }
    // Start the forkserver
    let use_ptrace = std::env::var("AFL_SYSCALL_PTRACE").as_deref() == Ok("1");
    if use_ptrace {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let mut parent = PtraceSyscallForkserverParent::new();
            if let Err(err) = start_forkserver(&mut parent) {
                eprintln!("Forkserver unexpected error: {err}");
                std::process::exit(1);
            }
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            eprintln!(
                "AFL_SYSCALL_PTRACE=1 requested, but ptrace syscall tracing is only implemented for linux x86_64 in v1"
            );
            std::process::exit(1);
        }
    } else {
        if let Err(err) = start_forkserver(&mut MaybePersistentForkserverParent::new()) {
            eprintln!("Forkserver unexpected error: {err}");
            std::process::exit(1);
        }
    }
}
