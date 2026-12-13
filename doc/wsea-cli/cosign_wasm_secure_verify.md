## cosign wasm secure verify

Verify exact module bytes, pinned signer, X.509 path, fresh CRLs and local rollback state

```
cosign wasm secure verify <module> [flags]
```

### Options

```
      --detached stringArray   detached v2 evidence file (repeatable)
  -h, --help                   help for verify
      --module-id string       protected module identity for detached evidence
      --policy string          protected WSEA policy file (required)
```

### SEE ALSO

* [cosign wasm secure](cosign_wasm_secure.md)	 - Manage embedded WSEA custom-section signatures and offline UWVM trust

