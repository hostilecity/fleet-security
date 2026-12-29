# Fleet Security

**Inventory, vulnerabilities, hardening and patching for Linux VMs.**

A Ruby on Rails server and dashboard (`server/`) and a Rust agent on each VM (`agent/`), for Debian 13 and Ubuntu 26.04 LTS. Built in phases: inventory and liveness, then config/CIS/package/vulnerability reporting, then allowlisted remote tasks. See `docs/requirements.md`.

Project structure:
```
  docs/
    requirements.md
    mockups/
    decisions/
    operations/     # installation and operations guides
    api/            # agent API spec, JSON Schemas, example payloads (issue P0-CONTRACT)
    security/       # security overview for reviewers, and the data dictionary
    backlog/        # issues.yml (issue stubs) and specs/ (implementation details, source of truth)
  server/
  agent/
  ops/              # deployment and Docker Compose install, backup, restore, and restore-drill scripts
  .github/
```

**Install it:** the server, [with Docker Compose](docs/operations/self-host.md) or [deployed by GitHub Actions](docs/operations/install-server.md), then [agents](docs/operations/install-agent.md). All installation and operations guides, including the [configuration reference](docs/operations/configuration.md) and [troubleshooting](docs/operations/troubleshooting.md): [docs/operations/](docs/operations/README.md).

**See it:** `cd server && bin/demo` starts it with an example fleet of 40 hosts in about a minute ([the demo server](docs/operations/demo.md)).

- Contributing, branch and commit conventions: [CONTRIBUTING.md](CONTRIBUTING.md)
- Decisions (ADRs): [docs/decisions/](docs/decisions/README.md)
- Running it all locally (tests, server, a simulated fleet, a real agent): [docs/operations/running-locally.md](docs/operations/running-locally.md)
- Server setup and development: [server/README.md](server/README.md)
- Backup, restore, and the restore drill: [docs/operations/backup-and-restore.md](docs/operations/backup-and-restore.md)
- Agent build and checks: [agent/README.md](agent/README.md)
- For security reviewers: [security overview](docs/security/README.md), with every field the agent sends in the [data dictionary](docs/security/data-dictionary.md)
- Reporting a vulnerability: [SECURITY.md](SECURITY.md)
- License: [MIT](LICENSE)
