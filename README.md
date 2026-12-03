# netbox-vpnaas-plugin (VPNaaS)

A [NetBox](https://github.com/netbox-community/netbox) plugin for **VPN as a Service**: reusable IPsec / OpenVPN
security profiles (including post-quantum options), AAA, connection profiles, VPN gateways and VPN services.

The plugin's Django app label is `netbox_vpnaas`. In NetBox it appears as **VPNaaS**, and its pages live under
`/plugins/vpnaas/` (REST API: `/api/plugins/vpnaas/`).

> **Status: early development (0.4.x).** All four sections of the data model are implemented: Security (IPsec and
> OpenVPN 2.7), AAA, Connection Profiles and VPN. Expect breaking changes until 1.0.

## Principles

- **No secrets in NetBox.** Only references (Vault path / secret ID) are stored — never key material.
- **Crypto choices are pre-defined in code.** Every algorithm carries static metadata: IANA ID, strongSwan and
  FortiGate keyword, security status (*recommended / acceptable / deprecated / forbidden*) and flags (AEAD, IKEv1,
  post-quantum, …). Values that exist in NetBox core's VPN app are kept 1:1. *Forbidden* values are never offered
  and always rejected.
- **Only valid combinations are allowed.** A field whose condition doesn't hold (e.g. *Integrity* with an AEAD
  cipher) is hidden in the form and stored as empty. The REST API rejects a value in a hidden field with HTTP 400.
- **One proposal = one combination.** A proposal holds exactly one encryption, integrity / PRF and key exchange
  (plus optional additional key exchanges), like NetBox core's proposals. Alternatives are further proposals, and two
  proposals can't differ only by name.
- **Order = preference.** The proposals of a policy are ordered. Drag items to reorder them in
  the UI; the API keeps the order you send.

## Data model

```
VPN Service ──< VPN ──> Connection Profile ──< VPN Gateway (Device / VM, interface, IP, subnets)
                   ├──> AAA Profile ──> Authentication(s), Authorization(s), Accounting
                   └──> Security Profile: IPsec Profile or OpenVPN Profile (exactly one)
```

### Security

| Model | URL | Description |
| --- | --- | --- |
| **IKE Proposal** | `ike-proposals/` | One IKE SA combination: IKE version, encryption, integrity (non-AEAD only), PRF, primary key exchange (DH group) and up to seven additional key exchanges (RFC 9370, e.g. ML-KEM), lifetime and rekey jitter. |
| **IKE Policy** | `ike-policies/` | Ordered IKE proposals + peer authentication *type* (certificate / PSK) and method / signature scheme / hash, remote user authentication requirement (details live in AAA), PPK requirement (RFC 8784), reauthentication. |
| **IPsec Proposal** | `ipsec-proposals/` | One Child SA combination: ESP or AH, encryption, integrity (non-AEAD / AH only), PFS key exchange plus additional key exchanges, ESN. |
| **IPsec Policy** | `ipsec-policies/` | Ordered IPsec proposals + lifetimes (seconds / KB / packets), rekey jitter, replay window, TFC padding. |
| **Compliance Baseline** | `compliance-baselines/` | Customer / contract policy for IPsec and/or OpenVPN: minimum security status, PQ / user-auth requirements, allowed peer auth types and algorithms, PFS / IKEv1 rules, maximum lifetimes, OpenVPN TLS rules. |
| **IPsec Profile** | `ipsec-profiles/` | What a VPN references: IKE policy + IPsec policy + optional compliance baseline, target platform (strongSwan / FortiGate / generic) and status (planned / active / deprecated / retired). |
| **OpenVPN TLS Profile** | `openvpn-tls-profiles/` | Control channel: crypto library, TLS 1.2 / 1.3, cipher suites, TLS groups (incl. hybrid ML-KEM), certificate profile, trust model, control channel wrapping (tls-crypt-v2 / tls-crypt / tls-auth), renegotiation. Renders the OpenVPN options. |
| **OpenVPN Data Channel Profile** | `openvpn-data-channel-profiles/` | `data-ciphers`, fallback, `--auth` (non-AEAD only), DCO, replay window. Compression is never modeled (`allow-compression no`). |
| **OpenVPN Profile** | `openvpn-profiles/` | What a VPN references: TLS + data channel profile, client certificate (required / optional), user authentication requirement, compliance baseline, status. |

### AAA

| Model | URL | Description |
| --- | --- | --- |
| **Authentication** | `authentication/` | The exact credentials for the peer authentication *type* a security profile chooses: a PSK as a **Vault URL**, or a certificate + CA from [netbox-certificate-plugin](https://github.com/ThaseG/netbox-certificate-plugin) (plain strings when that plugin isn't installed). |
| **Authorization** | `authorization/` | Certificate DN regex, OCSP, per-tunnel RADIUS rules, MOBIKE. |
| **Accounting** | `accounting/` | Accounting rules (template syntax) plus an optional NetBox config context and config template. |
| **AAA Profile** | `profiles/` | Local or RADIUS; authentications (required), authorizations, accounting. |

### Connection Profiles

| Model | URL | Description |
| --- | --- | --- |
| **Connection Profile** | `connection-profiles/` | Remote access (IPsec / OpenVPN) or site-to-site (IPsec; remote gateway host IPs and static / dynamic routing). Remote networks are NetBox prefixes. Its page lists its gateways, with an *Add* button. |
| **VPN Gateway** | `gateways/` | A NetBox Device or Virtual Machine, its interface and IP (an interface's only IP is pre-selected), and the prefixes behind it (from the profile's remote networks). |

### VPN

| Model | URL | Description |
| --- | --- | --- |
| **VPN** | `vpns/` | Connection profile + AAA profile + exactly one security profile (one field in the UI and API). |
| **VPN Service** | `vpn-services/` | VPNs + optional config context / template. Its page lists every gateway of every VPN with checkboxes and the **ReDeploy / ReApply / Stop / OS Patch / SW Upgrade** buttons (see below). |

Every object also has *Optional JSON parameters*, description, comments, tags, custom fields, journal and change log.

Computed, read-only values (UI and API):

- **Post-Quantum** — a proposal is PQ when any (additional) key exchange is ML-KEM; a policy when all its proposals
  are PQ (IKE policies also when a PPK is required).
- **strongSwan / FortiGate proposal** — the proposal rendered for that platform (empty when a selected value isn't
  supported there), e.g. `aes256gcm16-prfsha384-x25519-ke1_mlkem768`.
- **strongSwan Proposals / FortiGate Phase 1 or 2** (policies) — the ordered proposals rendered for strongSwan
  (each exactly) and as FortiGate `set proposal` / `set dhgrp` / `set addkeN` lines.
- **Requires User Authentication / User Auth Transport** (IKE policies) — the contract to the AAA section
  (`ikev2-eap`).
- **Peer Authentication Type / Requires User Authentication / User Auth Transport / Post-Quantum** (IPsec
  profiles) — taken from the IKE policy.
- **Compliance State / Findings / Last Evaluated** (IPsec profiles) — the profile evaluated against its baseline
  (*compliant*, *non-compliant* with readable findings, or *not evaluated* without a baseline). Stored, and
  recalculated whenever the profile or any linked proposal, policy or baseline changes.
- **Warnings** — deprecated algorithms, aggressive mode with PSK, no PFS, anti-replay disabled, packet lifetime on
  FortiGate, and combinations FortiGate will accept beyond the listed proposals (FortiGate has one proposal list and
  one group list per phase).

Main validation rules:

- An AEAD cipher hides *Integrity*; any other cipher requires it. Each combination exists only once.
- IKEv1: no PRF, no additional key exchanges, no AEAD, mode required, no user authentication (XAuth is not
  offered), no PPK.
- Additional KE *N* is available only when *N−1* is filled in. A key exchange method is used at most once per
  proposal. ML-KEM-1024 is allowed only as an additional key exchange. For IPsec, additional key exchanges need a PFS
  group.
- Certificate peer authentication requires a method and a signature scheme. RSA-PSS, Ed25519/448 and ML-DSA need
  *Digital Signature (RFC 7427)*. Ed25519/448 and ML-DSA need the *Identity* hash. EAP-only users require a
  certificate on the gateway.
- All proposals of a policy share the IKE version (IKE) or protocol (IPsec). A proposal used by a policy can't be
  deleted.
- Compliance baselines: IPsec fields are hidden unless *IPsec* is in *Applies To* (same for OpenVPN). *Forbidden*
  is never a valid minimum, and an allowed value can't be below the minimum status.
- IPsec profiles: the baseline must apply to IPsec, and an IKEv1 policy needs a baseline that allows IKEv1. With
  target platform strongSwan / FortiGate, every selected algorithm must exist on that platform (FortiGate: ESP only,
  ML-KEM only as an additional key exchange). Policies and baselines used by a profile can't be deleted.
- OpenVPN: PQ TLS groups need TLS 1.3 and a crypto library with ML-KEM; ML-DSA certificates need ML-DSA support;
  DCO needs AEAD data ciphers; an optional client certificate requires (and is required by) "user auth only".
- AAA: a PSK must be a URL to Vault (never the key). Certificates / CAs must exist in netbox-certificate-plugin.
- Connection profiles: site-to-site is IPsec only and needs host remote gateway IPs and routing. A remote network
  still used by a gateway can't be removed. Gateways: the interface must belong to the Device / VM, the IP to the
  interface, and the subnets must be remote networks of the profile.
- VPNs: the security profile type must match the connection profile's protocol; deprecated / retired profiles
  can't be newly used (existing VPNs keep them, with a warning); with a strongSwan / FortiGate IPsec profile every
  gateway's NetBox Platform slug must match (one VPN = one platform); the AAA authentications must match the
  security profile's peer authentication type. These are re-checked when a gateway, connection profile, security
  profile, IKE policy, authentication or AAA profile changes. Profiles used by a VPN can't be deleted.

### VPN Service actions (webhooks)

Each button fires a custom NetBox event: *VPN Service ReDeploy*, *ReApply*, *Stop*, *OS Patch* or *SW Upgrade*. To
send it somewhere, create a **Webhook** (Operations → Webhooks) and an **Event Rule** with object type
*VPNaaS › VPN Service*, the event type(s) you want, and the webhook as action. The payload (`data`) holds **all
fields of the VPN service** (its VPNs serialized in full), the `action`, and the `selected_gateways` (VPN + full
gateway). Each run is also recorded in the VPN service's journal. Triggering needs the *change* permission on the
VPN service.

## Compatibility

| Plugin Version | NetBox Version | Python Version |
| --- | --- | --- |
| 0.1.x – 0.4.x | 4.6.x | \>= 3.12 |

The pinned combination built and deployed by this repo's CI/CD pipeline is tracked in [`versions.sh`](versions.sh).

## Installation

### Option A: existing NetBox installation

```bash
source /opt/netbox/venv/bin/activate
pip install git+https://github.com/ThaseG/netbox-vpnaas-plugin.git
```

Enable it in `configuration.py` (or `plugins.py`):

```python
PLUGINS = ["netbox_vpnaas"]
```

Then run `python manage.py migrate` and `python manage.py collectstatic --no-input`, and restart NetBox.

### Option B: Docker (bundled demo/CI stack)

[`ci/docker/`](ci/docker/) builds NetBox with this plugin baked in, together with its sibling plugins
[netbox-cve-plugin](https://github.com/ThaseG/netbox-cve-plugin) and
[netbox-certificate-plugin](https://github.com/ThaseG/netbox-certificate-plugin) (pinned in
[`plugin_requirements.txt`](ci/docker/plugin_requirements.txt)). NetBox is served over plain HTTP on host port `8083`
(override with `NETBOX_HOST_PORT`), so it can run next to the certificate plugin's stack (8081) and the CVE plugin's
stack (8082) on the same runner.

```bash
source versions.sh
cp ci/docker/.env.example ci/docker/.env   # fill in real values, see comments in the file
docker compose --env-file ci/docker/.env -f ci/docker/docker-compose.yml up -d --build
```

## Development

| Path | Purpose |
| --- | --- |
| [`netbox_vpnaas/`](netbox_vpnaas/) | The plugin: choice sets + metadata, models, REST API, UI views, migrations, tests. |
| [`ci/docker/`](ci/docker/) | Docker Compose stack + Dockerfile used both for local runs and the CI/CD deploy. |
| [`ci/scripts/`](ci/scripts/) | Pre-cleanup, live smoke test, demo data seeding. |
| [`versions.sh`](versions.sh) | Pinned NetBox version and the plugin's own release version. |

Run the test suite and linters the same way CI does:

```bash
ruff check netbox_vpnaas/
ruff format --check netbox_vpnaas/
python manage.py makemigrations netbox_vpnaas --check --dry-run
python manage.py test netbox_vpnaas
```

### CI/CD

[`.github/workflows/ci-cd.yml`](.github/workflows/ci-cd.yml) runs on every push to `main`, in the same seven
stages as netbox-cve-plugin and netbox-certificate-plugin:

1. **Pre-Clean** — tears down this repo's previous stack *and wipes its volumes*, so every deploy starts from an
   empty database.
2. **Code-Review** — `ruff`, `shellcheck`, `yamllint`, JSON validation of the seed data, and a check that
   `pyproject.toml`'s version matches `versions.sh`.
3. **Build** — builds the NetBox + plugins image.
4. **CVE Scan** — Trivy scan of the image (report-only).
5. **Test** — deploys the stack, then runs `manage.py check`, a migration drift check
   (`makemigrations netbox_vpnaas --check`), the Django test suite (`manage.py test netbox_vpnaas`), and a live HTTP
   smoke test ([`ci/scripts/smoke-test.sh`](ci/scripts/smoke-test.sh)): session login, the plugin pages (and the
   sibling plugins' pages), and an API round trip on an IKE proposal, IKE / IPsec policy, compliance baseline and
   IPsec profile (computed compliance state).
6. **Test Deployment** — seeds demo data through the REST API
   ([`test-deployment.py`](ci/scripts/test-deployment.py) + [`test-deployment.json`](ci/scripts/test-deployment.json)):
   platforms, gateway devices / VMs, prefixes, certificate-plugin objects, then single-combination IKE / IPsec
   proposals and policies (AEAD, non-AEAD, IKEv1, post-quantum, PPK), OpenVPN profiles, AAA, connection profiles,
   gateways, VPNs, VPN services and compliance
   baselines and IPsec profiles (compliant, non-compliant, not evaluated), and opens every plugin page.
7. **Deploy** — tags the repo `v<NETBOX_VPNAAS_PLUGIN_VERSION>` if that tag doesn't exist yet.

The pipeline needs the same repository Secrets and Variables as the sibling plugins; see
[`ci/docker/.env.example`](ci/docker/.env.example) for the list and how to generate each value.

Because every deploy wipes the database, schema changes are edited directly into
[`0001_initial.py`](netbox_vpnaas/migrations/0001_initial.py) until the first real release.

## License

[BSD 3-Clause](LICENSE)
