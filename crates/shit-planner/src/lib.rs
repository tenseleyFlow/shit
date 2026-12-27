// SPDX-License-Identifier: AGPL-3.0-or-later

//! Undo planner and inverse-op DAG for `shit`.
//!
//! This crate is **pure**: no I/O, no syscalls. Inputs are `CaptureEvent`s
//! fetched from a `PlannerStore` plus a `StateProbe` over the live
//! filesystem. Output is an `UndoPlan` — a topologically-ordered DAG of
//! `InverseOp`s with conflict annotations.
//!
//! See `.docs/sprints/S03-undo-planner-spec.md` for the design and
//! `.docs/audits/planner-spec.md` for the longer rationale.

mod birth;
pub mod cohort;
pub mod coverage_catalog;
pub mod db;
pub mod env;
pub mod events;
pub mod exec_log;
pub mod executor;
pub mod executors;
mod folder_checkpoint;
pub mod inode;
pub mod inverse;
pub mod metadata;
pub mod network;
pub mod network_diff;
pub mod orchestrator;
pub mod path_bytes;
pub mod plan;
pub mod plan_forward;
#[cfg(test)]
mod plan_scenarios;
pub mod probe;
pub mod probe_live;
pub mod proc;
mod projected;
pub mod refuse;
mod rename_calls;
pub mod services;
pub mod shell_state_render;
pub mod store;
pub mod time;

pub use plan::{PlanOptions, plan};

pub use env::{
    DEFAULT_IGNORE, DEFAULT_IGNORE_PREFIXES, DEFAULT_REDACT_SUBSTRINGS, EnvDiff, EnvFilter,
    canonicalize as env_canonicalize, diff_env_blocks, diff_env_maps, hash_env, hash_env_block,
    parse_block as env_parse_block, redact_value,
};
pub use events::{
    COMMAND_CAPTURE_GAP, CaptureEvent, CaptureEventKind, CommandId, CommandRecord, EventId,
    FilePreImageSource, NetworkTool, PackageManager, PackageOpKind, ProcessOpKind, ServiceState,
    SystemdScope, TreeOp,
};
pub use exec_log::{ExecLog, ExecLogError, default_dir as exec_log_default_dir, read_all};
pub use executor::{
    BlobReadError, BlobReader, ConflictPolicy, ExecutionOutcome, ExecutionRecord, ExecutionReport,
    InMemoryBlobReader, InMemoryPrivilegedOpRouter, InverseOpExecutor, NoOpPrivilegedOpRouter,
    OutcomeKind, PlanSummary, PrivilegedOpOutcome, PrivilegedOpRouter,
};
pub use executors::FileExecutor;
pub use inode::{BlobHash, InodeRef};
pub use inverse::{
    AliasDiff, Conflict, ContainerOp, ContainerRuntime, DbEngine, FuncDiff, InverseOp, InverseTier,
    OptDiff, PlanNode, PlanWarning, RollbackHint, UndoPlan,
};
pub use metadata::{CaptureToken, DeviceNode, FileKind, FileMetadata, UntrustedSource};
pub use network::{
    IP_MUTATING, IPTABLES_MUTATING, NFT_MUTATING, PFCTL_MUTATING, RestoreMethod, UFW_MUTATING,
    is_ip_mutating, is_iptables_mutating, is_nft_mutating, is_pfctl_mutating, is_ufw_mutating,
    restore_method,
};
pub use orchestrator::{Orchestrator, PathsFilterError, compile_paths_filter};
pub use probe::{ProbeStat, StateProbe};
pub use probe_live::{LiveStateProbe, hash_file};
pub use proc::{KillCommand, KillTarget, parse_kill, parse_pattern_kill};
pub use services::{
    LAUNCHCTL_MUTATING_VERBS, SERVICE_MUTATING_VERBS, SYSTEMCTL_MUTATING_VERBS,
    is_launchctl_mutating, is_service_mutating, is_systemctl_mutating, parse_freebsd_service,
    parse_launchctl_print, parse_systemctl_show,
};
pub use store::PlannerStore;
pub use time::{SeqRange, TimePoint, TimeRange};

#[cfg(test)]
mod tests {
    #[test]
    fn crate_wires_up() {
        assert_eq!(2 + 2, 4);
    }
}
