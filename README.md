# pkgd-registry-server

The backend registry server for `pkgd`, providing package publishing, downloading, search, and account management.

## Running with Docker

The entire stack (Registry Server + PostgreSQL database) is fully containerized and configured to run seamlessly with Docker.

### Prerequisites
- Docker & Docker Compose (Docker version 20.10+ / Compose V2)

### 1. Start the Stack

To build and start both the PostgreSQL database and the registry server in the background:

```bash
docker compose up --build -d
```

Once running, the registry server will be accessible at:
- **Web UI & API:** `http://localhost:9999`
- **Install Script:** `http://localhost:9999/install.sh`

### 2. View Logs

```bash
# Follow logs for the registry server
docker compose logs -f registry

# Follow all logs
docker compose logs -f
```

### 3. Stop the Stack

```bash
docker compose down
```

To stop and also delete persisted data volumes (database & package storage):

```bash
docker compose down -v
```

---

## Configuration & Environment Variables

You can configure the service by creating a `.env` file or setting environment variables:

| Variable | Default | Description |
|---|---|---|
| `PORT` | `9999` | Host port mapped to the registry |
| `DATABASE_URL` | `postgres://postgres:postgres@db:5432/pkgd_registry` | Database connection string |
| `BASE_URL` | `https://pkgd.cc` | Public base URL used for canonical links, OpenGraph tags, and `sitemap.xml` |
| `RUST_LOG` | `info,pkgd_registry_server=debug,tower_http=info` | Logging verbosity |

### Reverse Proxy (Optional)

If running in production behind an external reverse proxy (such as Nginx Proxy) connected via an external network:

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d
```
