# Published schemas and package URL tests (SBOM-EXPORT, #570)

What the SBOM export is tested against, copied unchanged from their publishers, so that no test needs the network. `server/spec/requests/api/operator/sbom_spec.rb` and `server/spec/lib/package_url_spec.rb` read them. They stay under their own licences, not the repository's MIT licence (see the repository's `NOTICE`), and are not in the server image.

| Files | From | Licence |
|---|---|---|
| `cyclonedx/bom-1.6.schema.json`, `spdx.schema.json`, `jsf-0.82.schema.json` | [CycloneDX/specification](https://github.com/CycloneDX/specification), tag `1.6.2`, commit `e833d732337dd33aceb45ff1991f896796f1e5e7`, `schema/` | Apache License 2.0 (`cyclonedx/LICENSE`) |
| `spdx/spdx-schema.json` | [spdx/spdx-spec](https://github.com/spdx/spdx-spec), tag `v2.3`, commit `aadf3b0b8dbbabdb4d880b0fc714255fea436ff7`, `schemas/` | Creative Commons Attribution 3.0 Unported (`spdx/LICENSE`), Copyright Linux Foundation and its Contributors |
| `purl/deb-test.json` | [package-url/purl-spec](https://github.com/package-url/purl-spec), commit `7c32581565c36dcd5b84b01caf5593160a8225ea`, `tests/types/` | MIT (`purl/LICENSE`), Copyright the purl authors |

`cyclonedx/spdx.schema.json` is CycloneDX's list of licence ids, which `bom-1.6.schema.json` refers to. It is not the SPDX document schema.
