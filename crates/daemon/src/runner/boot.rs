// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which boot of the system this is.

use licketysync_engine::runtime::BootId;

/// This boot's ID, for [`Parts::boot`](super::Parts::boot); `None` where it cannot
/// be told, which costs one more reading of every file after a program that did not
/// stop in order.
///
/// A virtual machine put back to an earlier state has the ID it had then (every
/// copy of one snapshot has the same), so only a computer that says it is none is
/// believed. x86 processors say so; others do not, and get `None`.
#[must_use]
pub fn this_boot() -> Option<BootId> {
    #[cfg(all(target_os = "linux", any(target_arch = "x86", target_arch = "x86_64")))]
    {
        let processors = std::fs::read_to_string("/proc/cpuinfo").ok()?;
        let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
        is_no_virtual_machine(&processors)
            .then(|| parse(&id))
            .flatten()
    }
    #[cfg(not(all(target_os = "linux", any(target_arch = "x86", target_arch = "x86_64"))))]
    None
}

/// Whether `/proc/cpuinfo` lists the processor's features and `hypervisor`, which
/// every common one sets for its guests, is not among them.
#[cfg(any(
    test,
    all(target_os = "linux", any(target_arch = "x86", target_arch = "x86_64"))
))]
fn is_no_virtual_machine(processors: &str) -> bool {
    let mut flags = processors
        .lines()
        .filter_map(|line| line.strip_prefix("flags"))
        .peekable();
    flags.peek().is_some()
        && flags.all(|line| line.split_whitespace().all(|flag| flag != "hypervisor"))
}

/// A UUID, as the kernel writes it.
#[cfg(any(
    test,
    all(target_os = "linux", any(target_arch = "x86", target_arch = "x86_64"))
))]
fn parse(id: &str) -> Option<BootId> {
    let digits: String = id.trim().chars().filter(|c| *c != '-').collect();
    if digits.len() != 2 * licketysync_engine::runtime::BOOT_LEN
        || !digits.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let number = u128::from_str_radix(&digits, 16).ok()?;
    (number != 0).then(|| BootId(number.to_be_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_boot_id_is_read_as_the_kernel_writes_it() {
        let id = parse("00112233-4455-6677-8899-aabbccddeeff\n");
        let bytes = 0x0011_2233_4455_6677_8899_aabb_ccdd_eeff_u128.to_be_bytes();
        assert_eq!(id, Some(BootId(bytes)));
        for wrong in [
            "",
            "00112233",
            "+0112233-4455-6677-8899-aabbccddeeff",
            "00000000-0000-0000-0000-000000000000",
            "00112233-4455-6677-8899-aabbccddeeff00",
        ] {
            assert_eq!(parse(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_virtual_machines_boot_is_not_believed() {
        let own = "processor\t: 0\nflags\t\t: fpu sse2 ht\nbugs\t\t:\n";
        assert!(is_no_virtual_machine(own));
        assert!(!is_no_virtual_machine(
            "flags\t\t: fpu sse2\n\nflags\t\t: fpu hypervisor sse2\n"
        ));
        assert!(!is_no_virtual_machine("Features\t: fp asimd\n"), "not x86");
        assert!(!is_no_virtual_machine(""));
    }

    #[test]
    fn this_boot_is_the_same_at_every_call() {
        assert_eq!(this_boot(), this_boot());
    }
}
