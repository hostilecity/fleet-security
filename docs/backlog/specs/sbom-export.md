# SBOM-EXPORT: CycloneDX and SPDX inventory per host

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- Streams from the host's package set. Schemas vendored for tests with their licences.

## Rules and edge cases

- An unreadable or unsupported package report is an error, never an empty SBOM.
- The document names the report's time, not the request's, as its timestamp.

## Tests

- Schema validation, purl corpus for both distributions, names with `+` and epochs.

## Open questions

None.

## Decided

- **One scope, `sbom:read`.** It implies no other, and `packages:read` does not give it. No existing credential gains it.
- **`format=cyclonedx|spdx`** chooses the document, not the `Accept` header, so a URL says what it gives.
- **`409 sbom_unavailable` with a reason** when the packages of the host's current machine are not known. Unlike `/packages`, an unreadable report is an error also when an earlier list was read: an SBOM travels to tools that would not see the warning.
- **An epoch is part of the version** (`@1:2.4.47-2`), as the purl specification's `deb` examples have it. An `epoch` qualifier is for rpm.
- **`distro` is `debian-13`**, not the codename the specification's examples use: it is known for every release. **`upstream`** is not in the specification. It is Syft's and Grype's name for the source package, and the only way to give it on the binary package's URL. It is given for every package, without a version, since the agent does not report the source's.
- **The timestamp is the earlier of when the report was collected and when it arrived**, so an agent whose clock is ahead cannot date an SBOM in the future. Both standards mean the document's creation by that field, so both formats also say `timestamp-is=package-report` and `generated-at` (review of #619).
- **30 SBOMs a minute for each credential** (`FLEET_OPERATOR_API_SBOM_LIMIT_PER_MINUTE`), below the 120 reads they count in, since a long one takes about a second (review of #619).
- **Vendor packages stay under the distribution's namespace** with `repository_url` and a supplier. The agent matches them by name, architecture and version to an allow-listed repository. No other package gets a supplier.
- **Everything is read before the first byte**, so a failure is an error answer and never half a document. The text is then streamed. The rows are at most 20,000, the limit of a report.
- Not audited, as every read (ADR 0033).

## As built (#570)

| What | Where |
|---|---|
| What the SBOM says, and why there is none | `HostSbom` |
| The two formats | `Sbom`, `Sbom::Cyclonedx`, `Sbom::Spdx` |
| Package URLs | `PackageUrl` |
| The endpoint | `OperatorApi::V1::SbomsController` |
| The published schemas and purl tests | `server/spec/fixtures/sbom/`, with their licences |

- **Schemas:** CycloneDX 1.6 (tag `1.6.2`) and SPDX 2.3 (tag `v2.3`), unchanged from their publishers' repositories. The purl project's own `deb` tests are run too.
- **Statements:** 13, for 3 packages and for 20,000 (a spec compares them).
- **Measured** through the request stack in the test environment, on two shared CPUs, median of 5: 600 packages in about 0.1 s; 20,000 in about 0.95 s in either format (5.4 MB of CycloneDX, 10.1 MB of SPDX).
- **For the owner to confirm:** the scope's wording on the form for a new service credential.

## Left out

- A button in the dashboard, an SBOM of the whole fleet, and software installed without dpkg (FR-6.11).
- `package_report_old` is not among the caveats of a host that was never evaluated, as in the compliance read. The timestamp says how old the report is.
