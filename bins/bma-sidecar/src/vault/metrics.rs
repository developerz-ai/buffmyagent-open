//! The vault's counters on `/metrics`. `bma_sidecar_vault_unwrap_rate_limited_total` is the alarm
//! counter of slice 25, step 8: org-key loads refused by the rate limits.

use bma_managed::ManagedVault;

/// The vault's counters as Prometheus text. No label: no org, secret or value is in a metric.
#[must_use]
pub fn metrics_text(vault: &ManagedVault) -> String {
    let read = vault.metrics();
    let counters = [
        ("org_key_unwraps", read.org_key_unwraps),
        ("unwrap_rate_limited", read.rate_limited),
        ("org_key_cache_hits", read.org_key_cache_hits),
        ("root_rewraps", read.root_rewraps),
        ("pointer_reads", read.pointer_reads),
        ("pointer_cache_hits", read.pointer_cache_hits),
        ("data_key_cache_hits", read.data_key_cache_hits),
        ("opens", read.opens),
        ("revoked", read.revoked),
        ("seals", read.seals),
        ("activations", read.activations),
        ("destroys", read.destroys),
        ("swept", read.swept),
        ("sweep_fenced", read.sweep_fenced),
        ("sweep_pointer_reads", read.sweep_pointer_reads),
    ];
    let gauges = [
        ("org_keys_in_memory", read.org_keys_in_memory),
        ("data_keys_in_memory", read.data_keys_in_memory),
    ];
    let mut out = String::new();
    for (name, value) in counters {
        out.push_str(&format!(
            "# TYPE bma_sidecar_vault_{name}_total counter\nbma_sidecar_vault_{name}_total {value}\n"
        ));
    }
    for (name, value) in gauges {
        out.push_str(&format!(
            "# TYPE bma_sidecar_vault_{name} gauge\nbma_sidecar_vault_{name} {value}\n"
        ));
    }
    out
}
