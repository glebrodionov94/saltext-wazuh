# Security policy

Version 1.x is the maintained public interface. No release is certified against every live Wazuh deployment.
Report vulnerabilities privately using GitHub private vulnerability reporting if
enabled; otherwise contact the repository owner privately. Do not post passwords,
tokens, private keys or sensitive API output in issues.

## Threat model

- A Wazuh management minion or master is privileged and must be trusted.
- TLS server verification is mandatory. Restrict custom CA trust to the correct
  deployment. HTTP redirects are refused. Proxy environment inheritance is opt-in.
- No secret-bearing response bodies are included in extension error messages.
  Do not enable HTTP wire debugging. Salt itself can record CLI arguments, Pillar,
  logs and job results; manage access to those systems separately.
- Use SDB for minion credentials, restrictive filesystem permissions and separate
  low-privilege read-only and write-capable profiles.
- Restrict Salt publisher ACLs to necessary functions. Never grant untrusted users
  execution access to the controller or token minting.
- No automatic destructive retry, no wildcard deletes, no disabled TLS verification.
  Explicit destructive and permission-changing operations require confirmation.
- Enrollment secrets are written only to a newly created mode-0600 POSIX file.
  Place the file in a private directory; revoke the token if delivery fails.
- Shared agent XML is parsed with external entities and DTD forbidden.
  Salt fileserver contents are not secret; do not use them to deliver credentials.
- No automatic rollback or locking across controllers. Serialize mutations and test
  in an isolated deployment; back up Wazuh and its security configuration first.

Indexer writes are restricted to exact names in the configured allowlist and to the documented settings. Content writes require a distinct opt-in and explicit confirmation; only the draft space is edited. No automatic promotion or security-index writes are provided.
