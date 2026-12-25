use super::*;

#[test]
fn budget_is_three_quarters_of_free_resources() {
    let resources = Resources {
        memory_available: 1_000_000_000,
        cpus: 8,
        open_files_limit: 1024,
    };
    let budget = resources.budget();
    assert_eq!(budget.memory, 750_000_000);
    assert_eq!(budget.cpus, 6);
    assert_eq!(budget.open_files, 768);
    // memory: 750 MB / 4 MiB = 178, cpus: 6 * 48 = 288, fds: (768-64)/1 = 704
    assert_eq!(budget.max_peers, 178);
}

#[test]
fn file_descriptors_can_be_the_binding_limit() {
    let resources = Resources {
        memory_available: 100 * 1024 * 1024 * 1024,
        cpus: 64,
        open_files_limit: 128,
    };
    // (96 - 64) / 1 = 32: one connection is one socket descriptor.
    assert_eq!(resources.budget().max_peers, 32);
}

#[test]
fn the_cpu_budget_binds_on_a_well_provisioned_desktop() {
    // Plenty of memory and descriptors, eight cores: the CPU budget is the
    // honest limit, and it lands near mainstream clients' defaults.
    let resources = Resources {
        memory_available: 8 * 1024 * 1024 * 1024,
        cpus: 8,
        open_files_limit: 1024,
    };
    // cpus: 6 * 48 = 288; memory and descriptors allow far more.
    assert_eq!(resources.budget().max_peers, 288);
}

#[test]
fn tiny_machines_still_get_one_peer() {
    let resources = Resources {
        memory_available: 1024,
        cpus: 1,
        open_files_limit: 0,
    };
    assert_eq!(resources.budget().max_peers, 1);
}

#[test]
fn detection_yields_usable_values() {
    let resources = Resources::detect();
    assert!(resources.cpus >= 1);
    assert!(resources.budget().max_peers >= 1);
}
