//! Zero-dependency, deterministic diff engine and rug-pull lockfile verifier
//! for AI agent tool catalogs, MCP `tools/list` schemas, and capability manifests.
//!
//! `scopedrift` parses snapshots in A2A, MCP, OpenAI, Anthropic, or declarative TOML
//! capability manifest formats into a canonical, key-order-independent model,
//! computes FIPS-180-4 SHA-256 digests, classifies capability widenings, schema
//! loosenings, and heuristic prompt-injection drift, and enforces fail-closed
//! waivers and `SCOPEDRIFT-LOCK-1` lockfiles.

#![forbid(unsafe_code)]

mod a2a;
pub mod confusable;
pub mod cross;
pub mod diff;
pub mod error;
pub mod evidence;
pub mod git;
pub mod heuristic;
pub mod json;
pub mod lockfile;
pub mod model;
pub mod parse;
pub mod path;
pub mod probe;
pub mod probe_http;
pub mod refs;
pub mod render;
pub mod sha256;
pub mod sign;
pub mod toml;
pub mod waiver;
pub mod witness;

pub use cross::{FleetFinding, FleetFindingKind, FleetReport, NamedCatalog, audit_fleet};
pub use diff::{
    DiffReport, DiffSummary, FailOn, Finding, FindingKind, Severity, StaleWaiver, diff_catalogs,
};
pub use error::{Error, Result};
pub use evidence::{EVIDENCE_SCHEMA, Evidence, Outcome, SCOPEDRIFT_NON_CLAIMS, Subject};
pub use lockfile::{LOCKFILE_FORMAT, LockedTool, Lockfile};
pub use model::{
    ApprovalLevel, Catalog, EffectLevel, InputFormat, ManifestPolicy, McpAnnotations, ToolSpec,
};
pub use parse::{FormatSelection, parse_catalog};
pub use probe::{
    ClientIdentity, EquivocationDelta, PROBE_NON_CLAIMS, ProbeCapture, ProbeReport, ProbeTarget,
    probe_equivocation, probe_mcp_http, probe_mcp_stdio, probe_target_equivocation,
};
pub use probe_http::HttpEndpoint;
pub use refs::{RefRefusal, resolve_local_refs};
pub use sign::{
    DEFAULT_SSH_NAMESPACE, sha256_bytes_hex, sign_bytes_ssh, sign_file_ssh, verify_bytes_ssh,
    verify_lockfile_sha256,
};
pub use waiver::{Waiver, apply_waivers, parse_waivers};
pub use witness::{WideningWitness, WitnessStatus, synthesize_widening_witness};
