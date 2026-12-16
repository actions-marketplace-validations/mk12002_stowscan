# Dependency confusion (R2)

## The attack

Many organizations depend on **internal** packages — `mycorp-auth`,
`@mycorp/telemetry` — that live only in a private registry. Dependency confusion
exploits how resolvers pick between registries: if the *same name* also exists on
the **public** registry, a misconfigured or default-configured resolver may fetch
the **public** one, because it's a higher version or simply because both indexes
are consulted. An attacker who learns your internal names (they leak in error
messages, logs, `package.json` fragments, job postings) can register them
publicly and wait for a build to pull their code instead of yours.

It works because **the name is the only key**, and a private name is not
automatically reserved on the public registry.

## What Stowaway looks for

R2 needs to know which names are *yours*, so you tell it:

```sh
stowaway scan . --internal-prefix mycorp- --internal-prefix @mycorp/
```

Then R2 flags:

- **Internal-namespace names not pinned to a private registry** — a declared
  dependency whose name matches one of your internal prefixes but which no
  lockfile pins to a private source. That is exactly the confusion exposure: the
  name is claimable publicly and nothing forces the private source.
- **Mixed-registry lockfiles** — a lockfile that resolves some packages from a
  private registry and others (that look internal) from the public one.

Because R2 fires on names *you have declared internal*, it is **explicit and
high-confidence** — which is why an isolated R2 at HIGH confidence is one of the
few [P0-alone rules](../architecture/risk-model.md). You asserted the namespace;
a public-resolvable match to it is a real, actionable exposure. If the names resolve
from your own registry, pass it with `--trusted-registry`.

**R2-INDEX** needs no prefix. It reports pip's `--extra-index-url`, `find-links` and
uv's unsafe index strategies, in requirements files, `pyproject.toml` and `pip.conf`.
pip takes the highest version from any index, so a public package can beat yours.

## Remediation the finding points to

The finding's remediation is concrete: claim/block the name on the public
registry, and scope your resolver to the private registry for that namespace
(npm scoped-registry config; pip `--index-url` with hash pinning; the equivalent
per ecosystem).

## Scope and honesty

Without `--internal-prefix`, R2 cannot know which names are internal. It only reports
names with words such as `internal` or `corp`, at low confidence. The
network-dependent half of this problem (actually querying the public registry to
confirm the name is *currently* registered) is **out of scope by design**:
Stowaway is offline. It tells you the *exposure* exists; confirming live
registration is a job for a networked step. See
[how it compares](../COMPARISON.md).
