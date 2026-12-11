# elastic-wasi-security

Declarative security policies for WASI guests running on [wasmtime](https://wasmtime.dev/).

A policy is a small TOML file that says which arguments and environment variables a
guest gets, which host directories it can see, and which sockets it may bind or connect to.
This crate parses the policy into a `WasiSecurity` value. The host then applies that value
to a `wasmtime_wasi::WasiCtxBuilder`.

## Installation

```toml
[dependencies]
elastic-wasi-security = { git = "https://github.com/elasticproject-eu/wasi-security" }
```

## Policy format

See [`examples/policy.toml`](examples/policy.toml) for a fully commented example. Every section is optional.

```toml
arguments = ["--verbose"]          # guest argv

[env]                              # extra guest environment variables
LOG_LEVEL = "debug"

[storage]                          # entries are `host::guest`, or one path used for both
readonly = ["/srv/models::/models"]
mount    = ["/var/lib/task::/data"] # read-write

[network]
allow_ip_name_lookup = false       # allow DNS resolution
bind    = ["tcp://0.0.0.0:8080"]   # local addresses the guest may bind/listen on
connect = ["tcp://10.0.0.5:5432"]  # remote addresses the guest may connect/send to
```

Network rules use the form `[tcp://|udp://]<ip>:<port>`:

- No scheme means the rule applies to both TCP and UDP.
- An unspecified IP (`0.0.0.0` or `[::]`) matches any host.
- Port `0` matches any port.

An empty policy denies all networking.

## Usage

### Parse a policy

```rust
use elastic_wasi_security::WasiSecurity;

let raw = std::fs::read_to_string("examples/policy.toml")?;
let policy = WasiSecurity::from_toml(&raw)?;

assert_eq!(policy.arguments.as_deref(), Some(&["--verbose".to_string()][..]));
assert!(policy.has_network_rules());
```

### Check socket access

`allows_socket` uses the same signature as wasmtime's socket check, so you can also call it directly:

```rust
use elastic_wasi_security::WasiSecurity;
use wasmtime_wasi::sockets::SocketAddrUse;

let policy = WasiSecurity::from_toml(r#"
    [network]
    bind    = ["tcp://0.0.0.0:8080"]
    connect = ["udp://0.0.0.0:53"]
"#)?;

assert!(policy.allows_socket("127.0.0.1:8080".parse()?, SocketAddrUse::TcpBind));
assert!(policy.allows_socket("1.1.1.1:53".parse()?, SocketAddrUse::UdpSend));
assert!(!policy.allows_socket("1.1.1.1:53".parse()?, SocketAddrUse::TcpConnect));
```

Accepted TCP clients (`TcpAccept`) and inbound datagrams (`UdpReceive`) are always allowed.
The wildcard bind that the OS performs implicitly before `connect`/`send` is allowed when
the policy has a `connect` rule for that protocol.

### Apply a policy to a `WasiCtxBuilder`

```rust
use std::sync::Arc;
use elastic_wasi_security::WasiSecurity;
use wasmtime_wasi::{FsPerms, WasiCtxBuilder};

fn build_ctx(policy: WasiSecurity) -> wasmtime::Result<WasiCtxBuilder> {
    let mut builder = WasiCtxBuilder::new();

    if let Some(args) = &policy.arguments {
        builder.args(args);
    }
    if let Some(env) = &policy.env {
        for (k, v) in env {
            builder.env(k, v);
        }
    }

    for (host, guest) in &policy.storage_readonly {
        builder.preopened_dir(host, guest, FsPerms::ReadOnly)?;
    }
    for (host, guest) in &policy.storage_mount {
        builder.preopened_dir(host, guest, FsPerms::ReadWrite)?;
    }

    builder
        .allow_tcp(policy.uses_tcp())
        .allow_udp(policy.uses_udp())
        .allow_ip_name_lookup(policy.allow_ip_name_lookup);

    let policy = Arc::new(policy);
    builder.socket_addr_check(move |addr, use_| {
        let allowed = policy.allows_socket(addr, use_);
        Box::pin(async move { allowed })
    });

    Ok(builder)
}
```

### Loading a policy provider plugin

Instead of reading a file, a host can load the policy from a shared library that exports
`get_wasi_security_instance` (for example an attribute-based access control component).
The `WasiSecurityProvider` wrapper loads that library with [`dlopen2`](https://docs.rs/dlopen2):

```rust
use dlopen2::wrapper::Container;
use elastic_wasi_security::{WasiSecurityProvider, WasmWorkloadMetadata};

let provider: Container<WasiSecurityProvider> =
    unsafe { Container::load("libmy_policy_provider.so") }?;

let policy = provider.get_wasi_security_instance(
    "<provider-specific config>",
    WasmWorkloadMetadata {
        id: "task-42".into(),
        name: "my-task".into(),
        inputs: vec![],
        env: None,
        worker_node_id: Some("proplet-1".into()),
    },
)?;
```

## License

Apache-2.0. See [LICENSE](LICENSE).


## Acknowledgements

This work has been partially supported by the ELASTIC project, which received funding from the Smart Networks and Services Joint Undertaking (SNS JU) under the European Union’s Horizon Europe research and innovation programme under Grant Agreement No 101139067. Views and opinions expressed are however those of the author(s) only and do not necessarily reflect those of the European Union. Neither the European Union nor the granting authority can be held responsible for them. This funding supported individual contributor organisations, not the W3C or this community group as a whole.

