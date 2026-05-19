# agent-toolprint (Rust)

Rust port of [`@p-vbordei/agent-toolprint`](https://github.com/p-vbordei/agent-toolprint).
Byte-deterministic-compatible: passes the same conformance vectors.

`agent-toolprint` is a double-signed receipt format for AI-agent tool
invocations. The agent signs. The tool counter-signs. Anyone with the public
keys can verify offline — no host, no service, no chain.

```bash
cargo add agent-toolprint
```

## 30-second example

```rust
use agent_toolprint::{
    countersign_tool, did_key_from_ed25519_pubkey, sha256_hash, sign_agent, verify,
    DidKeyResolver, Plaintext, VerifyOptions,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use serde_json::json;

#[tokio::main]
async fn main() {
    let agent_sk = SigningKey::generate(&mut OsRng);
    let tool_sk = SigningKey::generate(&mut OsRng);
    let agent_did = did_key_from_ed25519_pubkey(&agent_sk.verifying_key().to_bytes()).unwrap();
    let tool_did = did_key_from_ed25519_pubkey(&tool_sk.verifying_key().to_bytes()).unwrap();
    let args = json!({"query": "bun docs"});
    let response = json!({"results": ["https://bun.sh/docs"]});

    let receipt = json!({
        "v": "tp/0.1",
        "id": "0192b6c7-4e58-7a2d-ae9e-6c77f3e20c44",
        "ts": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "agent": {"did": agent_did, "key_id": "agent"},
        "tool":  {"did": tool_did,  "key_id": "tool"},
        "call":   {"name": "search", "args_hash":     sha256_hash(&args).unwrap()},
        "result": {"status": "ok",   "response_hash": sha256_hash(&response).unwrap()},
        "nonce":  STANDARD.encode([0u8; 32]),
    });

    let env = countersign_tool(
        &sign_agent(&receipt, &agent_sk.to_bytes()).unwrap(),
        &tool_sk.to_bytes(),
    ).unwrap();

    let resolver = DidKeyResolver;
    let mut opts = VerifyOptions::new(&resolver);
    opts.plaintext = Some(Plaintext {
        args: Some(args), response: Some(response),
    });
    let res = verify(&env, &opts).await;
    assert!(res.ok);
}
```

## Why this exists

The TypeScript reference defines a small, stable receipt protocol (DSSE + JCS +
Ed25519, `did:key` identities). This crate is the Rust implementation of the
same wire format — produced bytes are byte-identical, signatures verify across
languages, and the same conformance vectors pass.

## Conformance

```bash
cargo test
```

All 15 TS vectors across SPEC §6 clauses C1–C4 pass here.

## License

Apache 2.0 — see [LICENSE](./LICENSE).
