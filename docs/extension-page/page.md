---
description: Your company login, your role's secrets: S3, Postgres, APIs and more from a secrets service.
license: MIT
docs: https://hugr-lab.com/docs/tresor/
---

## No keys in notebooks

As soon as DuckDB needs a lake on S3, a Postgres or an API, keys spread into notebooks, `.env` files and CI
variables. With tresor they stay in one secrets service. You log in with your company account, and DuckDB finds the secrets
that your roles may use.

### Log in once

```sql
ATTACH 'tresor:secrets.corp.example' AS corp;
FROM corp.whoami();
FROM corp.secrets();
```

The browser opens the first time. After that your login is kept in the credential store of your system. Without a
browser you get a link and a code.

### Then just query

```sql
-- the secret is found by its scope
FROM 's3://lake/sales/*.parquet';
-- or by its name
ATTACH 'host=crm.corp dbname=sales' AS crm
  (TYPE postgres, SECRET crm);
```

## What you get

- **Secrets by role.** S3, GCS, Azure, Postgres, MySQL, HTTP APIs, Iceberg catalogs and every other secret type of
  DuckDB. Take a role away, and new lookups stop getting its secrets once the login renews its token, usually within
  minutes. Connections that are already open stay open.
- **No secrets on disk.** A secret is fetched when a query needs it and stays in memory for a short time.
- **Your identity provider.** Entra ID, Okta, Keycloak, Auth0 or another one that speaks OpenID Connect.
- **Jobs without passwords.** GitHub Actions, Kubernetes and Azure managed identities log in with what they already
  are, once your identity provider trusts them.

## You need a secrets service

tresor is the client. The service is [tresor-server](https://github.com/hugr-lab/tresor-server): one container
in your own infrastructure, with your database, your keys and a web console for administrators.
[The demo](https://hugr-lab.com/docs/tresor-server/quickstart/) runs with Docker Compose on your machine. Another
service can take its place if it speaks the [open protocol](https://hugr-lab.com/docs/tresor/protocol/).

### A job in GitHub Actions

```sql
CREATE SECRET etl (TYPE tresor,
  SCOPE 'tresor:secrets.corp.example', FLOW 'federated',
  ASSERTION_SOURCE 'github_actions',
  ASSERTION_AUDIENCE 'api://AzureADTokenExchange',
  CLIENT_ID '...', OAUTH_SCOPE 'api://duckdb-secrets/.default',
  ISSUER 'https://login.microsoftonline.com/<tenant id>/v2.0');
ATTACH 'tresor:secrets.corp.example' AS corp;
```

This one is for Entra ID. The workflow needs the permission `id-token: write`, and the identity provider must
trust the repository: [jobs and pipelines](https://hugr-lab.com/docs/tresor/pipelines/).

## Good to know

- In every new DuckDB process run the `LOAD` line from above before `ATTACH`.
- Who may use a secret can also read it on their own machine. Where that is too much, let the service hand out short-lived
  personal credentials: [the security model](https://hugr-lab.com/docs/tresor/security/).
- Administrators create secrets from DuckDB too: `CREATE PERSISTENT SECRET ... IN corp`, then grant
  them to a role.
